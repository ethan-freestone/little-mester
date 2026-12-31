#!/usr/bin/env python3
"""Exercise hosted named-profile qualification.

This qualification is intended only for a fresh disposable hosted-KVM runner
after the fixed production installer has enrolled its unprivileged owner.
"""

from __future__ import annotations

import base64
import contextlib
import ctypes
import errno
import fcntl
import grp
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import pathlib
import pty
import pwd
import re
import secrets
import select
import shlex
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import termios
import textwrap
import time
import uuid
import zlib

REPO = pathlib.Path(__file__).resolve().parent.parent
PROFILE_NAME = "ci-profile"
PROFILE_PEER_NAME = "ci-profile-peer"
PROFILE_GUEST_LOCAL_NAME = "ci-profile-local"
PROFILE_QUALIFICATION_NAMES = (
    PROFILE_NAME, PROFILE_PEER_NAME, PROFILE_GUEST_LOCAL_NAME)
PROFILE_CONTROL_RECOVERY_BASE_SHA = "d4e41a1bc458dbe5b51a2da02de16bc09a0b6bba"
# Pin the native-MCP prerequisite squash merge at the consolidation branch base.
# An intermediate commit from the deleted prerequisite branch is not guaranteed
# to exist in a fresh checkout after that branch is removed.
PROFILE_MCP_UPDATE_REFERENCE_SHA = "02506acc74152336e723f3261a684649e95bdce7"
PROFILE_MCP_UPDATE_BUNDLE_PATHS = (
    "lib/vm/little-mester-mcp.cjs",
    "lib/vm/mcp-profile-settings.py",
    "lib/vm/opencode-cli-config.py",
)
PROFILE_MCP_STORE_PREFIX = "/home/mester/.lm-profile-native-ci-"
TRUST_KEY = pathlib.Path("/etc/little-mester-vm/profile-control-trust.pem")
OWNER_RECORD = pathlib.Path("/etc/little-mester-vm/profile-control-owner.json")
CONTROL_HELPER = pathlib.Path("/usr/libexec/little-mester-vm/profile-control")
PROFILE_STAGE_REPORTER = pathlib.Path("/usr/lib/little-mester-vm/vm-stage-reporting.py")
CONTROL_SUDOERS = pathlib.Path("/etc/sudoers.d/little-mester-vm-profile-control")
PROFILE_PROBE_PARENT = pathlib.Path("/var/lib/little-mester-vm")
PROFILE_PROBE_MARKER_ROOT = PROFILE_PROBE_PARENT / "acceptance-probe-accounts"
PROFILE_PROBE_ACCOUNT_RE = re.compile(r"lm-policy-[0-9a-f]{16}\Z")
SHA_RE = re.compile(r"[0-9a-f]{40}\Z")
PROFILE_CLEANUP_RECEIPT_SCHEMA = 4
PROFILE_CLEANUP_TOTAL_BUDGET_SECONDS = 17 * 60
PROFILE_CLEANUP_SINGLE_COMMAND_LIMIT_SECONDS = 180
PROFILE_ENROLLED_PRESERVE_ENV = (
    "GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "RUNNER_TEMP",
    "LM_CI_SOURCE_HEAD_SHA",
)
PROFILE_STARTED = False
PROFILE_VERIFIED_SHUTDOWN_DURATION_MS: int | None = None
PROFILE_QUALIFICATION_PHASE = "preflight"
PROFILE_JOB_MODE = "named-profile"
PROFILE_STAGE_REPORT_PATH: pathlib.Path | None = None
PROFILE_PROC_SECURITY_FAILED = False
PROFILE_PROC_SECURITY_ERROR = ""
PROFILE_PROC_SECURITY_FAILURE_STATUS: str | None = None
PROFILE_PROC_SECURITY_DURATION_MS = 0
PROFILE_PROC_SECURITY_CHECKS = {"descriptor": 0, "namespace": 0}
PROFILE_SUMMARY_STAGES: dict[str, dict[str, object]] = {}
PROFILE_WORKSPACE_EVIDENCE_LIMIT = 4096
PROFILE_REASSIGNMENT_SENTINEL = ".profile-reassignment-sentinel"
PROFILE_WORKSPACE_SECURITY_ERRNOS = frozenset((
    errno.EACCES, errno.EPERM, errno.ELOOP, errno.ENOTDIR, errno.EROFS,
    errno.EEXIST, errno.ENXIO, errno.ENODEV, errno.EISDIR))
PROFILE_WORKSPACE_SECONDARY_GID_LEAVES = frozenset((
    ".profile-secondary-gid/host", ".profile-secondary-gid/renamed",
    ".profile-secondary-gid/guest"))
PROFILE_LAST_COMMAND: list[str] | None = None
PROFILE_LAST_COMMAND_STAGE: str | None = None
PROFILE_LAST_COMMAND_RESULT: dict[str, object] | None = None
PROFILE_LAST_COMMAND_SEQUENCE = 0
PROFILE_QUALIFICATION_ATTEMPT_COMMAND_SEQUENCE = 0
PROFILE_QUALIFICATION_ATTEMPT_UNIT: str | None = None
PROFILE_JOURNAL_CURSOR: str | None = None


def _profile_cleanup_receipt_path(*, required: bool) -> pathlib.Path | None:
    """Derive one run-attempt-scoped, owner-private receipt path under RUNNER_TEMP."""
    runner_temp = os.environ.get("RUNNER_TEMP", "")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "")
    if not runner_temp or not run_id or not attempt:
        if required:
            raise RuntimeError("profile cleanup receipt requires the hosted run identity")
        return None
    if (not pathlib.Path(runner_temp).is_absolute()
            or re.fullmatch(r"[0-9]{1,20}", run_id) is None
            or re.fullmatch(r"[1-9][0-9]{0,5}", attempt) is None):
        raise RuntimeError("profile cleanup receipt path identity is malformed")
    parent = pathlib.Path(runner_temp)
    try:
        parent_info = os.lstat(parent)
        resolved = parent.resolve(strict=True)
    except OSError as error:
        raise RuntimeError("profile cleanup receipt parent is unavailable") from error
    if (resolved != parent or not stat.S_ISDIR(parent_info.st_mode)
            or stat.S_ISLNK(parent_info.st_mode) or parent_info.st_uid != os.getuid()
            or parent_info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
        raise RuntimeError("profile cleanup receipt parent has unsafe identity or permissions")
    return parent / f"little-mester-profile-fixtures-{run_id}-{attempt}.json"


def _read_profile_cleanup_receipt(*, required: bool = True) -> tuple[pathlib.Path, dict] | None:
    path = _profile_cleanup_receipt_path(required=required)
    if path is None:
        return None
    try:
        before = os.lstat(path)
    except FileNotFoundError:
        if required:
            raise RuntimeError("this hosted run has no profile fixture ownership receipt")
        return None
    if (not stat.S_ISREG(before.st_mode) or stat.S_ISLNK(before.st_mode)
            or before.st_uid != os.getuid() or stat.S_IMODE(before.st_mode) != 0o600
            or before.st_nlink != 1 or not 0 < before.st_size <= 64 * 1024):
        raise RuntimeError("profile fixture ownership receipt has unsafe metadata")
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        opened = os.fstat(fd)
        if ((opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
                or not stat.S_ISREG(opened.st_mode) or opened.st_uid != os.getuid()
                or stat.S_IMODE(opened.st_mode) != 0o600 or opened.st_nlink != 1):
            raise RuntimeError("profile fixture ownership receipt changed while opening")
        raw = bytearray()
        while block := os.read(fd, min(8192, 64 * 1024 + 1 - len(raw))):
            raw.extend(block)
            if len(raw) > 64 * 1024:
                raise RuntimeError("profile fixture ownership receipt exceeds its bound")
        current = os.stat(path, follow_symlinks=False)
        if (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino):
            raise RuntimeError("profile fixture ownership receipt changed while reading")
    finally:
        os.close(fd)
    try:
        receipt = json.loads(bytes(raw))
    except (UnicodeError, json.JSONDecodeError) as error:
        raise RuntimeError("profile fixture ownership receipt is malformed") from error
    expected_keys = {"schema", "run_id", "attempt", "sha", "owner_uid", "profiles"}
    if (type(receipt) is not dict or set(receipt) != expected_keys
            or type(receipt["schema"]) is not int
            or receipt["schema"] != PROFILE_CLEANUP_RECEIPT_SCHEMA
            or receipt["run_id"] != os.environ["GITHUB_RUN_ID"]
            or receipt["attempt"] != os.environ["GITHUB_RUN_ATTEMPT"]
            or not isinstance(receipt["sha"], str)
            or SHA_RE.fullmatch(receipt["sha"]) is None
            or type(receipt["owner_uid"]) is not int or receipt["owner_uid"] <= 0
            or type(receipt["profiles"]) is not dict
            or not set(receipt["profiles"]) <= set(PROFILE_QUALIFICATION_NAMES)):
        raise RuntimeError("profile fixture ownership receipt has an unsupported identity")
    for name, identity in receipt["profiles"].items():
        if (type(identity) is not dict
                or set(identity) != {
                    "generation", "runtime_sha", "units", "disk", "catalog", "ports"}
                or not isinstance(identity["generation"], str)
                or re.fullmatch(
                    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                    identity["generation"]) is None
                or not isinstance(identity["runtime_sha"], str)
                or SHA_RE.fullmatch(identity["runtime_sha"]) is None
                or type(identity["units"]) is not dict
                or set(identity["units"]) != {"vm", "proxy", "workspace", "metrics"}
                or type(identity["disk"]) is not dict
                or set(identity["disk"]) != {"device", "inode"}
                or any(type(identity["disk"][key]) is not int or identity["disk"][key] <= 0
                       for key in ("device", "inode"))
                or type(identity["catalog"]) is not dict
                or set(identity["catalog"]) != {"device", "inode"}
                or type(identity["catalog"]["device"]) is not int
                or identity["catalog"]["device"] < 0
                or type(identity["catalog"]["inode"]) is not int
                or identity["catalog"]["inode"] <= 0
                or type(identity["ports"]) is not dict
                or set(identity["ports"]) != {"ssh", "proxy", "metrics"}
                or any(type(identity["ports"][key]) is not int
                       for key in ("ssh", "proxy", "metrics"))
                or not 22223 <= identity["ports"]["ssh"] <= 23220
                or (identity["ports"]["ssh"] - 22223) % 3 != 0
                or identity["ports"]["proxy"] != identity["ports"]["ssh"] + 1
                or identity["ports"]["metrics"] != identity["ports"]["ssh"] + 2):
            raise RuntimeError("profile fixture ownership receipt has a malformed profile identity")
        derived = CONTROL._instance(name, receipt["owner_uid"], receipt["sha"])
        for role in ("vm", "proxy", "workspace", "metrics"):
            row = identity["units"][role]
            expected_unit = getattr(derived, f"{role}_unit")
            if (type(row) is not dict or set(row) != {"name", "identity"}
                    or row.get("name") != expected_unit):
                raise RuntimeError("profile fixture ownership receipt unit binding is malformed")
            unit_identity = row["identity"]
            if (type(unit_identity) is not dict
                    or set(unit_identity) != {"device", "inode", "sha256"}
                    or any(type(unit_identity[key]) is not int or unit_identity[key] <= 0
                           for key in ("device", "inode"))
                    or not isinstance(unit_identity["sha256"], str)
                    or re.fullmatch(r"[0-9a-f]{64}", unit_identity["sha256"]) is None):
                raise RuntimeError("profile fixture ownership receipt unit metadata is malformed")
    return path, receipt


def _write_profile_cleanup_receipt(path: pathlib.Path, receipt: dict) -> None:
    payload = (json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    if len(payload) > 64 * 1024:
        raise RuntimeError("profile fixture ownership receipt exceeds its fixed bound")
    fd, raw_temp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temp = pathlib.Path(raw_temp)
    try:
        os.fchmod(fd, 0o600)
        written = 0
        while written < len(payload):
            count = os.write(fd, payload[written:])
            if count <= 0:
                raise OSError("profile cleanup receipt write made no progress")
            written += count
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(temp, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(temp)
        except FileNotFoundError:
            pass


def begin_profile_cleanup_receipt(owner_uid: int, sha: str) -> None:
    """Record a fresh-run ownership boundary only after all fixture targets are absent."""
    require(type(owner_uid) is int and owner_uid > 0
            and isinstance(sha, str) and SHA_RE.fullmatch(sha) is not None,
            "profile cleanup receipt has an invalid owner or candidate SHA")
    path = _profile_cleanup_receipt_path(required=True)
    assert path is not None
    try:
        os.lstat(path)
    except FileNotFoundError:
        pass
    else:
        raise RuntimeError("preserving pre-existing profile cleanup receipt for this run")
    receipt = {
        "schema": PROFILE_CLEANUP_RECEIPT_SCHEMA,
        "run_id": os.environ["GITHUB_RUN_ID"],
        "attempt": os.environ["GITHUB_RUN_ATTEMPT"],
        "sha": sha,
        "owner_uid": owner_uid,
        "profiles": {},
    }
    _write_profile_cleanup_receipt(path, receipt)


def _profile_cleanup_remaining(deadline: float | None, action: str) -> float | None:
    if deadline is None:
        return None
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise RuntimeError(f"profile cleanup shared deadline expired before {action}")
    return remaining


def record_profile_cleanup_identity(name: str, owner_uid: int, run_sha: str, *,
                                    runtime_sha: str | None = None,
                                    fresh_install_output: str | None = None) -> None:
    """Bind cleanup authority to a profile created after this run's absent preflight."""
    runtime_sha = run_sha if runtime_sha is None else runtime_sha
    require(SHA_RE.fullmatch(run_sha) is not None
            and SHA_RE.fullmatch(runtime_sha) is not None,
            "profile cleanup receipt requires exact runtime SHA identities")
    loaded = _read_profile_cleanup_receipt()
    assert loaded is not None
    path, receipt = loaded
    require(receipt["sha"] == run_sha and receipt["owner_uid"] == owner_uid,
            "profile fixture ownership receipt does not match this candidate and owner")
    mapping_path = pathlib.Path("/etc/little-mester-vm/profiles") / name / "profile.json"
    mapping_bytes = SINGLETON_CI.protected_file_bytes(mapping_path, limit=1024 * 1024)
    catalog_info = SINGLETON_CI.protected_path_lstat(mapping_path.parent)
    require(catalog_info is not None and stat.S_ISDIR(catalog_info["mode"])
            and catalog_info["uid"] == 0 and catalog_info["gid"] == 0
            and stat.S_IMODE(catalog_info["mode"]) == 0o700,
            "new profile fixture catalog directory has unsafe cleanup identity")
    core = CONTROL._core()
    try:
        mapping = json.loads(mapping_bytes)
        mapping = core.validate_mapping(
            mapping, expected_name=name, expected_owner_uid=owner_uid, require_ready=True)
        instance = core.instance_from_mapping(
            mapping, expected_name=name, expected_owner_uid=owner_uid, require_ready=True)
    except (TypeError, ValueError, core.Refused) as error:
        raise RuntimeError("new profile fixture mapping failed its ownership validation") from error
    unit_root = pathlib.Path("/etc/systemd/system")
    units = {}
    roles = ("vm", "proxy", "workspace", "metrics")
    unit_paths = [unit_root / getattr(instance, f"{role}_unit") for role in roles]
    observed_unit_ids = SINGLETON_CI.protected_file_identities(unit_paths, limit=1024 * 1024)
    for role, unit_path in zip(roles, unit_paths):
        unit = getattr(instance, f"{role}_unit")
        observed = observed_unit_ids[str(unit_path)]
        require(observed["uid"] == 0 and observed["gid"] == 0
                and observed["mode"] == 0o644 and observed["nlink"] == 1,
                f"profile cleanup fixture unit has unsafe metadata: {unit}")
        units[role] = {
            "name": unit,
            "identity": {
                "device": observed["device"], "inode": observed["inode"],
                "sha256": observed["sha256"],
            },
        }
    disk = SINGLETON_CI.protected_path_lstat(instance.disk)
    require(disk is not None and stat.S_ISREG(disk["mode"])
            and disk["uid"] == instance.vm_uid and disk["gid"] == instance.vm_gid
            and stat.S_IMODE(disk["mode"]) == 0o600 and disk["nlink"] == 1,
            "new profile fixture disk has unsafe cleanup identity")
    require(mapping["runtime"]["sha"] == runtime_sha,
            "profile fixture runtime does not match the recorded cleanup SHA")
    identity = {
        "generation": mapping["provisioning"]["generation"],
        "runtime_sha": runtime_sha,
        "units": units,
        "disk": {"device": disk["device"], "inode": disk["inode"]},
        "catalog": {"device": catalog_info["device"], "inode": catalog_info["inode"]},
        "ports": {
            "ssh": instance.ssh_port,
            "proxy": instance.proxy_port,
            "metrics": instance.metrics_port,
        },
    }
    previous = receipt["profiles"].get(name)
    if previous is None:
        install_line = re.compile(
            rf"^Installed named VM profile {re.escape(name)} pinned to {runtime_sha} "
            r"generation=([0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-"
            r"[89ab][0-9a-f]{3}-[0-9a-f]{12})\.$",
            re.MULTILINE)
        match = install_line.search(fresh_install_output or "")
        require(match is not None and match.group(1) == identity["generation"],
                "profile cleanup receipt lacks proof of this exact fresh install transaction")
    if previous is not None and previous != identity:
        same_profile = (
            previous.get("generation") == identity["generation"]
            and previous.get("disk") == identity["disk"]
            and previous.get("units") == identity["units"]
            and previous.get("catalog") == identity["catalog"]
            and previous.get("ports") == identity["ports"])
        if not same_profile:
            raise RuntimeError("profile cleanup identity changed after this run recorded it")
    receipt["profiles"][name] = identity
    _write_profile_cleanup_receipt(path, receipt)


def registered_profile_cleanup_identity(name: str, owner_uid: int, sha: str) -> dict:
    loaded = _read_profile_cleanup_receipt()
    assert loaded is not None
    _path, receipt = loaded
    require(receipt["owner_uid"] == owner_uid and receipt["sha"] == sha
            and name in receipt["profiles"],
            f"profile {name} has no current-run cleanup identity")
    return receipt["profiles"][name]


def profile_cleanup_identity_json(identity: dict) -> str:
    payload = json.dumps(identity, sort_keys=True, separators=(",", ":"))
    if len(payload.encode("ascii")) > 8 * 1024:
        raise RuntimeError("profile cleanup identity exceeds its fixed request bound")
    return payload


def profile_cleanup_env(
        env: dict[str, str], name: str, owner_uid: int, run_sha: str) -> dict[str, str]:
    """Attach the current hosted receipt identity to one profile down request."""
    result = dict(env)
    identity = registered_profile_cleanup_identity(name, owner_uid, run_sha)
    result["LM_CI_PROFILE_CLEANUP_IDENTITY"] = profile_cleanup_identity_json(identity)
    return result


def guest_unmounted_path_check(path: str) -> str:
    """Return a strict mountpoint probe that distinguishes false from errors."""
    if not path.startswith("/") or "\0" in path:
        raise ValueError("guest workspace probe path must be absolute")
    quoted = shlex.quote(path)
    return (
        f"if /usr/bin/mountpoint -q -- {quoted}; then "
        "echo 'guest workspace path unexpectedly mounted' >&2; exit 1; "
        "else mountpoint_status=$?; test \"$mountpoint_status\" -eq 32; fi; "
    )


def _require_profile_cleanup_fully_removed(
        name: str, owner_uid: int, sha: str, expected: dict,
        mapping_path: pathlib.Path, *, deadline: float | None = None) -> None:
    """Prove an absent mapping is not hiding a loaded unit or residual profile state."""
    instance = CONTROL._instance(name, owner_uid, sha)
    unit_root = pathlib.Path("/etc/systemd/system")
    profile_paths = (
        instance.state_root,
        CONTROL.RUNTIME_ROOT / name,
        instance.workspace_dropin,
        instance.workspace_dropin.parent,
        instance.workspace_socket,
        pathlib.Path(str(instance.workspace_socket) + ".pid"),
        instance.metrics_socket,
        instance.qmp_socket,
        instance.proxy_port_file,
    )
    unit_names = [row["name"] for row in expected["units"].values()]
    unit_paths = [unit_root / unit for unit in unit_names]
    observed_paths = SINGLETON_CI.protected_paths_lstat(
        [mapping_path.parent, mapping_path, *unit_paths, *profile_paths],
        timeout=min(10, _profile_cleanup_remaining(
            deadline, "final removed-profile path batch") or 10))
    require(observed_paths[str(mapping_path.parent)] is None,
            f"profile catalog directory remains after removal: {name}")
    for path in (mapping_path, *unit_paths, *profile_paths):
        require(observed_paths[str(path)] is None,
                f"profile path remains after removal: {path.name}")

    require(CONTROL._require_profile_shutdown_terminal(
        instance, deadline=deadline,
        expected_ports=tuple(expected["ports"][key]
                             for key in ("ssh", "proxy", "metrics"))) == "absent",
        "profile unit graph remains loaded after removal")
    remaining = _profile_cleanup_remaining(deadline, "final pending-job check")
    jobs = SINGLETON_CI.run(
        ["/usr/bin/systemctl", "list-jobs", "--no-legend", "--no-pager"],
        timeout=15 if remaining is None else min(15, remaining), check=False)
    require(jobs.returncode == 0,
            "systemd pending jobs could not be checked after profile removal")
    pending = [
        line for line in (jobs.stdout or "").splitlines()
        if any(unit in line.split() for unit in unit_names)
    ]
    require(not pending, "profile has a pending systemd job after removal")
    final_paths = SINGLETON_CI.protected_paths_lstat(
        [mapping_path.parent, mapping_path, *unit_paths, *profile_paths],
        timeout=min(10, _profile_cleanup_remaining(
            deadline, "final removed-profile path recheck") or 10))
    require(final_paths[str(mapping_path.parent)] is None,
            f"profile catalog directory reappeared during removal verification: {name}")
    require(final_paths[str(mapping_path)] is None,
            f"profile mapping reappeared during removal verification: {name}")
    for path in (*unit_paths, *profile_paths):
        require(final_paths[str(path)] is None,
                f"profile path reappeared during removal verification: {path.name}")


def _verify_profile_cleanup_identity(name: str, owner_uid: int, sha: str,
                                     expected: dict, *,
                                     deadline: float | None = None) -> str | None:
    """Return ready/removing for a receipt-bound fixture, or None when fully removed."""
    mapping_path = pathlib.Path("/etc/little-mester-vm/profiles") / name / "profile.json"
    unit_root = pathlib.Path("/etc/systemd/system")
    expected_units = expected["units"]
    unit_paths = {role: unit_root / row["name"]
                  for role, row in expected_units.items()}
    observed_paths = SINGLETON_CI.protected_paths_lstat(
        [mapping_path.parent, mapping_path, *unit_paths.values()],
        timeout=min(10, _profile_cleanup_remaining(
            deadline, "profile mapping and unit preflight") or 10))
    catalog_info = observed_paths[str(mapping_path.parent)]
    map_info = observed_paths[str(mapping_path)]
    observed_units = {
        role: observed_paths[str(path)] for role, path in unit_paths.items()
    }
    if map_info is None and all(info is None for info in observed_units.values()):
        if catalog_info is not None:
            require(stat.S_ISDIR(catalog_info["mode"])
                    and catalog_info["uid"] == 0 and catalog_info["gid"] == 0
                    and stat.S_IMODE(catalog_info["mode"]) == 0o700
                    and (catalog_info["device"], catalog_info["inode"])
                    == (expected["catalog"]["device"], expected["catalog"]["inode"]),
                    f"preserving changed profile catalog identity: {name}")
            # The mapping may have been unlinked immediately before a crash.
            # Let the receipt-bound public removal route retire only this exact
            # directory; production rechecks that it is empty and all services
            # and persistent profile paths are absent while holding its locks.
            return "final-unlink"
        _require_profile_cleanup_fully_removed(
            name, owner_uid, sha, expected, mapping_path, deadline=deadline)
        return None
    require(map_info is not None,
            f"preserving partial or foreign profile cleanup fixture: {name}")
    require(catalog_info is not None and stat.S_ISDIR(catalog_info["mode"])
            and catalog_info["uid"] == 0 and catalog_info["gid"] == 0
            and stat.S_IMODE(catalog_info["mode"]) == 0o700
            and (catalog_info["device"], catalog_info["inode"])
            == (expected["catalog"]["device"], expected["catalog"]["inode"]),
            f"preserving changed profile catalog identity: {name}")
    mapping_bytes = SINGLETON_CI.protected_file_bytes(
        mapping_path, limit=1024 * 1024,
        timeout=min(10, _profile_cleanup_remaining(
            deadline, "profile mapping read") or 10))
    core = CONTROL._core()
    try:
        mapping = json.loads(mapping_bytes)
        mapping = core.validate_mapping(
            mapping, expected_name=name, expected_owner_uid=owner_uid, require_ready=False)
        instance = core.instance_from_mapping(
            mapping, expected_name=name, expected_owner_uid=owner_uid, require_ready=False)
    except (TypeError, ValueError, core.Refused) as error:
        raise RuntimeError(f"preserving changed or invalid profile mapping: {name}") from error
    require(mapping["provisioning"]["generation"] == expected["generation"]
            and mapping["runtime"]["sha"] == expected["runtime_sha"]
            and mapping["owner_uid"] == owner_uid
            and {
                "ssh": instance.ssh_port,
                "proxy": instance.proxy_port,
                "metrics": instance.metrics_port,
            } == expected["ports"],
            f"preserving profile mapping with a different run fixture generation: {name}")
    for role, row in expected_units.items():
        require(getattr(instance, f"{role}_unit") == row["name"],
                f"preserving changed profile unit binding: {name}/{role}")
    if mapping["state"] == "ready":
        require(all(info is not None for info in observed_units.values()),
                f"preserving partial or foreign profile cleanup fixture: {name}")
        disk = SINGLETON_CI.protected_path_lstat(
            instance.disk,
            timeout=min(10, _profile_cleanup_remaining(
                deadline, "profile disk identity check") or 10))
        require(disk is not None
                and (disk["device"], disk["inode"])
                == (expected["disk"]["device"], expected["disk"]["inode"]),
                f"preserving changed profile fixture disk identity: {name}")
        current_unit_paths = [unit_paths[role] for role in expected_units]
        actual_units = SINGLETON_CI.protected_file_identities(
            current_unit_paths, limit=1024 * 1024,
            timeout=min(10, _profile_cleanup_remaining(
                deadline, "profile unit identity batch") or 10))
        for role, row in expected_units.items():
            actual = actual_units[str(unit_paths[role])]
            actual_identity = {
                "device": actual["device"], "inode": actual["inode"],
                "sha256": actual["sha256"],
            }
            require(actual["uid"] == 0 and actual["gid"] == 0
                    and actual["mode"] == 0o644 and actual["nlink"] == 1
                    and actual_identity == row["identity"]
                    and observed_units[role] is not None
                    and (actual["device"], actual["inode"])
                    == (observed_units[role]["device"], observed_units[role]["inode"]),
                    f"preserving changed profile unit fixture identity: {name}/{role}")
        return "ready"
    require(mapping["state"] == "removing"
            and mapping.get("transaction", {}).get("operation") == "remove",
            f"preserving profile cleanup journal in unexpected state: {name}")
    provisioning = mapping.get("provisioning")
    artifacts = provisioning.get("artifacts") if isinstance(provisioning, dict) else None
    disk_record = artifacts.get("disk") if isinstance(artifacts, dict) else None
    require(isinstance(disk_record, dict)
            and (disk_record.get("device"), disk_record.get("inode"))
            == (expected["disk"]["device"], expected["disk"]["inode"]),
            f"preserving changed profile removal disk journal: {name}")
    unit_journal = mapping["transaction"].get("unit_files")
    require(isinstance(unit_journal, dict)
            and all(unit_journal.get(role) == row["identity"]
                    for role, row in expected_units.items()),
            f"preserving changed profile removal unit journal: {name}")
    present_units = [unit_paths[role] for role in expected_units
                     if observed_units[role] is not None]
    actual_units = (SINGLETON_CI.protected_file_identities(
        present_units, limit=1024 * 1024,
        timeout=min(10, _profile_cleanup_remaining(
            deadline, "partial profile unit identity batch") or 10))
        if present_units else {})
    for role, row in expected_units.items():
        if observed_units[role] is None:
            continue
        actual = actual_units[str(unit_paths[role])]
        actual_identity = {
            "device": actual["device"], "inode": actual["inode"],
            "sha256": actual["sha256"],
        }
        require(actual["uid"] == 0 and actual["gid"] == 0
                and actual["mode"] == 0o644 and actual["nlink"] == 1
                and actual_identity == row["identity"]
                and (actual["device"], actual["inode"])
                == (observed_units[role]["device"], observed_units[role]["inode"]),
                f"preserving changed profile unit fixture identity: {name}/{role}")
    return "removing"
PROFILE_DIAGNOSTIC_NAME = "little-mester-profile-failure-diagnostics.txt"
PROFILE_DIAGNOSTIC_LIMIT = 64 * 1024
KERNEL_JOURNAL_LIMIT = 80
KERNEL_JOURNAL_MAX_BYTES = 64 * 1024
KERNEL_JOURNAL_MAX_RECORD_BYTES = 8192
KERNEL_JOURNAL_CURSOR_RE = re.compile(r"[A-Za-z0-9=;:._+-]{1,512}\Z")
WORKSPACE_JOURNAL_LIMIT = 40
WORKSPACE_JOURNAL_MAX_BYTES = 64 * 1024
WORKSPACE_JOURNAL_MAX_RECORD_BYTES = 8192
WORKSPACE_JOURNAL_TIMEOUT = 5
WORKSPACE_JOURNAL_MAX_FAILURES = 4
WORKSPACE_JOURNAL_MAX_MESSAGES = 6
WORKSPACE_JOURNAL_MAX_MESSAGE_BYTES = 512
PROFILE_UNIT_JOURNAL_LIMIT = 20
PROFILE_UNIT_JOURNAL_MAX_BYTES = 8 * 1024
PROFILE_JOURNAL_COMMAND_STDERR_LIMIT = 320
PROFILE_ROUTE_JOURNAL_IDENTIFIER = "little-mester-profile-control"
PROFILE_ROUTE_JOURNAL_LIMIT = 64
PROFILE_ROUTE_JOURNAL_MAX_BYTES = 16 * 1024
PROFILE_ROUTE_JOURNAL_MAX_RECORD_BYTES = 2048
PROFILE_ROUTE_JOURNAL_MAX_EVENTS = 32
PROFILE_ROUTE_JOURNAL_TIMEOUT = 5
PROFILE_ROUTE_JOURNAL_PHASES = frozenset((
    "request_received", "maintenance_lock_wait", "maintenance_lock_acquired",
    "owner_authorized", "profile_lock_wait", "profile_lock_acquired",
    "profile_resolve_started", "profile_resolved", "ssh_artifacts_verified",
    "runtime_lease_wait", "runtime_lease_acquired", "terminal_stdio_verified",
    "privileges_dropped", "ssh_exec_started", "ssh_exec_returned", "helper_refused",
))
PROFILE_ROUTE_JOURNAL_MESSAGE_RE = re.compile(
    r"lm_profile_route operation=(ssh|tui) phase=([a-z_]+)"
    r"(?: status=(0|[1-9][0-9]{0,2}))?\Z")
PROFILE_PROC_CANDIDATE_DIAGNOSTIC_LIMIT = 16
PROFILE_DIAGNOSTIC_STDOUT_FOOTER_RESERVE = 256
WORKSPACE_JOURNAL_SAFE_PATHS = frozenset((
    "/usr/bin/virtiofsd",
    "/usr/lib/little-mester-vm/system-vm.py",
    "/usr/lib/little-mester-vm/system-vm-workspace.py",
    "/usr/libexec/little-mester-vm/profile-control",
    "/usr/lib/little-mester-vm/virtiofs-root/usr/bin/virtiofsd",
))
WORKSPACE_JOURNAL_URL_RE = re.compile(r"(?i)\bhttps?://[^\s\"'<>]+")
WORKSPACE_JOURNAL_QUOTED_ABSOLUTE_PATH_RE = re.compile(
    rf"""(?:
        "(?P<double>/(?:\\.|[^"\\]){{0,{WORKSPACE_JOURNAL_MAX_RECORD_BYTES}}})"
        |
        '(?P<single>/(?:\\.|[^'\\]){{0,{WORKSPACE_JOURNAL_MAX_RECORD_BYTES}}})'
    )""",
    re.DOTALL | re.VERBOSE)
WORKSPACE_JOURNAL_UNMATCHED_QUOTED_ABSOLUTE_PATH_RE = re.compile(
    rf"""(?:
        "/(?:\\.|(?!")[\s\S]){{0,{WORKSPACE_JOURNAL_MAX_RECORD_BYTES}}}\Z
        |
        '/(?:\\.|(?!')[\s\S]){{0,{WORKSPACE_JOURNAL_MAX_RECORD_BYTES}}}\Z
    )""",
    re.DOTALL | re.VERBOSE)
WORKSPACE_JOURNAL_ABSOLUTE_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9/])/(?!/)[^\s\"'<>]+")
WORKSPACE_JOURNAL_SENSITIVE_FIELD_RE = re.compile(
    rf"""(?ix)
    (?<![A-Za-z0-9/])\b(profile|name|comm|path|unit(?:_file)?|command|auth(?:orization)?|password|passwd|
       token|secret|api[_-]?key|private[_-]?key|ssh[_-]?key|host[_-]?key|identity|credentials?)
    \s*[:=]\s*
    (?:
        "(?:\\.|[^"\\]){{0,{WORKSPACE_JOURNAL_MAX_RECORD_BYTES}}}"
        |
        '(?:\\.|[^'\\]){{0,{WORKSPACE_JOURNAL_MAX_RECORD_BYTES}}}'
        |
        "(?:\\.|(?!")[\s\S]){{0,{WORKSPACE_JOURNAL_MAX_RECORD_BYTES}}}\Z
        |
        '(?:\\.|(?!')[\s\S]){{0,{WORKSPACE_JOURNAL_MAX_RECORD_BYTES}}}\Z
        |
        [^\s,;'"\\][^\s,;]{{0,{WORKSPACE_JOURNAL_MAX_RECORD_BYTES}}}
    )""",
    re.DOTALL)
WORKSPACE_JOURNAL_RELATIVE_PRIVATE_PATH_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_.-])(?:workspaces?|profiles?)/[^\s\"'<>]+")
WORKSPACE_JOURNAL_PROFILE_LABEL_RE = re.compile(
    r"(?i)\bprofile\s+[A-Za-z0-9._-]{1,128}")
WORKSPACE_JOURNAL_EXIT_STATUS_RE = re.compile(
    r"(?i)\bstatus=([0-9]{1,3})/[A-Z0-9_]{1,40}\b")
WORKSPACE_EXEC_PROPERTY_MAX_BYTES = 256 * 1024
WORKSPACE_EXEC_MAX_COMMANDS = 8
WORKSPACE_EXEC_CODE_ENUMS = frozenset(("exited", "killed", "dumped", "not-run"))
WORKSPACE_DAEMON_ERROR_PRIORITIES = frozenset((0, 1, 2, 3))
WORKSPACE_DAEMON_ERROR_CLASSES = frozenset((
    "configuration", "io", "panic", "permission", "protocol", "unclassified",
))
# Independently specified virtiofsd post-setup capability contract. Keep this
# separate from the launcher constant so a policy drift fails hosted checks.
EXPECTED_DAEMON_CAPS = frozenset((0, 1, 3, 4, 6, 7, 27, 31))
EXPECTED_BOOTSTRAP_CAPS = frozenset((
    "CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_FSETID CAP_SETGID CAP_SETUID "
    "CAP_SETPCAP CAP_SYS_CHROOT CAP_SYS_ADMIN CAP_MKNOD CAP_SETFCAP").split())
PROFILE_PROC_WRITE_CONTROLS = (
    "sys/kernel/hostname", "sys/kernel/core_pattern", "sysrq-trigger",
    "irq/default_smp_affinity",
)
PROFILE_HOST_ROOT_WITNESS = pathlib.Path("/etc/hostname")
PROFILE_OBSERVER_SOURCE = pathlib.Path(__file__).with_name("ci-kvm-profile-observer.py")
PROFILE_UNIT_RE = re.compile(
    r"little-mester-vm-profile-[0-9a-f]{12}(?:-(?:proxy|workspace|metrics))?\.service\Z")
PROFILE_VM_UNIT_RE = re.compile(r"little-mester-vm-profile-[0-9a-f]{12}\.service\Z")
PROFILE_WORKSPACE_UNIT_RE = re.compile(
    r"little-mester-vm-profile-[0-9a-f]{12}-workspace\.service\Z")
SYSTEMD_INVOCATION_ID_RE = re.compile(r"[0-9a-fA-F]{32}\Z")
WORKSPACE_CHILD_ROOT_FIELDS = frozenset((
    "namespaces", "status", "uid_map", "gid_map", "setgroups",
    "security_label", "mounts", "diagnostics", "kernel_release",
    "proc_mount_tree",
))
WORKSPACE_CHILD_BASE_STATE_FIELDS = frozenset((
    "namespaces", "status", "uid_map", "gid_map", "setgroups",
    "security_label", "mounts",
))
WORKSPACE_CHILD_STATE_FIELDS = WORKSPACE_CHILD_BASE_STATE_FIELDS | frozenset((
    "kernel_release", "proc_mount_tree",
))
WORKSPACE_NAMESPACE_NAMES = frozenset(("user", "mnt", "pid", "net"))
WORKSPACE_STATUS_FIELDS = frozenset((
    "Uid", "Gid", "NSpid", "CapEff", "CapPrm", "CapBnd", "CapInh",
    "CapAmb", "NoNewPrivs", "Seccomp",
))
WORKSPACE_MOUNT_TARGETS = frozenset((
    "namespace_root", "assigned_workspace", "profile_runtime",
    "default_workspace_bind", "default_socket_runtime", "minimal_root",
    "fresh_procfs_target", "workspace_bind_target",
))
WORKSPACE_FILESYSTEMS = frozenset((
    "9p", "autofs", "bpf", "btrfs", "cgroup", "cgroup2", "configfs",
    "debugfs", "devpts", "devtmpfs", "efivarfs", "ext2", "ext3", "ext4",
    "f2fs", "fuse", "fuseblk", "iso9660", "mqueue", "nfs", "nfs4",
    "overlay", "proc", "ramfs", "rootfs", "securityfs", "squashfs",
    "sysfs", "tmpfs", "tracefs", "udf", "vfat", "virtiofs", "xfs",
))
WORKSPACE_MOUNT_PROPAGATION = frozenset((
    "shared", "master", "propagate_from", "unbindable",
))
WORKSPACE_PROC_MOUNT_LOCATIONS = frozenset((
    "proc-root", "proc-sys", "proc-sysrq-trigger", "proc-irq", "proc-bus",
    "proc-fs", "other-proc-descendant",
))
WORKSPACE_PROC_TREE_UNAVAILABLE_REASONS = frozenset((
    "read-failed", "oversized", "malformed", "budget-exceeded",
))
WORKSPACE_KERNEL_RELEASE_REASONS = frozenset(("read-failed", "invalid"))
WORKSPACE_KERNEL_RELEASE_RE = re.compile(r"[A-Za-z0-9._+-]{1,128}\Z")
WORKSPACE_PROC_TREE_MAX_ENTRIES = 8
WORKSPACE_PROC_TREE_MAX_MATCHED = 16384
WORKSPACE_PROC_TREE_MAX_BYTES = 2048
WORKSPACE_CHILD_STATE_MAX_BYTES = 4096
KERNEL_AUDIT_FIELD_RE = re.compile(
    r'(?<![A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]{0,31})='
    r'("([^"\\\r\n]{0,128})"|([A-Za-z0-9_.:+-]{1,128}))')
KERNEL_AUDIT_OPERATIONS = frozenset((
    "bind", "capable", "change_onexec", "change_profile", "chmod", "chown",
    "connect", "create", "exec", "file", "file_lock", "file_mmap", "file_mprotect",
    "file_perm", "getattr", "ioctl", "link", "listen", "mkdir", "mount", "mprotect",
    "network", "open", "pivot_root", "ptrace", "read", "receive", "rename", "rmdir",
    "send", "setattr", "signal", "socket", "socket_accept", "socket_bind",
    "socket_connect", "socket_create", "socket_listen", "socket_recvmsg",
    "socket_sendmsg", "umount", "unlink", "unshare", "userns_create", "write",
))
KERNEL_AUDIT_CLASSES = frozenset((
    "capability", "dbus", "file", "io_uring", "mount", "network", "namespace",
    "ptrace", "signal", "unix", "userns",
))
KERNEL_AUDIT_MASK_RE = re.compile(r"[rwxalckm]{1,16}\Z")


def load_module(name: str, path: pathlib.Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_file_location(name, path, loader=loader)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load fixed test policy: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


CONTROL = load_module("ci_profile_control", REPO / "lib/vm/profile-control.py")
WORKSPACE_POLICY = load_module("ci_profile_workspace", REPO / "lib/vm/system-vm-workspace.py")
WORKSPACE_DIAGNOSTIC_ERROR_TOKENS = WORKSPACE_POLICY.WORKSPACE_DIAGNOSTIC_ERROR_TOKENS
PROFILE_INSTALLER = load_module("ci_profile_installer", REPO / "tools/vm-system-install")
OWNER_ACCEPTANCE = load_module(
    "ci_profile_owner_acceptance", REPO / "tools/vm-owner-acceptance")
PROFILE_BOOTSTRAP = load_module(
    "ci_profile_bootstrap", REPO / "tools/vm-control-bootstrap")
SINGLETON_CI = load_module("ci_kvm_system_unit", REPO / "tests/ci-kvm-system-unit.py")
PROFILE_OBSERVER = load_module("ci_kvm_profile_observer", PROFILE_OBSERVER_SOURCE)
SYSTEM_ACCEPTANCE = load_module("ci_system_acceptance", REPO / "lib/vm/system-acceptance.py")
TUI_ACCEPTANCE = load_module("ci_tui_acceptance", REPO / "lib/vm/tui-acceptance.py")
GNU_TIMEOUT = load_module("ci_gnu_timeout_contract", REPO / "lib/vm/gnu-timeout-contract.py")
STAGE_REPORTING = SINGLETON_CI.STAGE_REPORTING
Stage = STAGE_REPORTING.Stage
# The production profile-control owner record fixes the shared runtime root;
# hosted qualification uses the same /opt/little-mester/v3 path as Ariadne.
CI_INSTALL_PREFIX = pathlib.Path("/opt/little-mester")
CI_INSTALL_PARENT = CI_INSTALL_PREFIX / "v3"

PROFILE_SUMMARY_STAGE_SPECS = {
    "preflight": ("Hosted profile preflight", "prerequisite", Stage.PROFILE_PREFLIGHT),
    "profile_signature": ("Profile-control signature", "prerequisite", Stage.PROFILE_SIGNATURE),
    "candidate_install": ("Candidate install", "prerequisite", Stage.PROFILE_CANDIDATE_INSTALL),
    "host_enrollment": ("Host enrollment", "prerequisite", Stage.PROFILE_HOST_ENROLLMENT),
    "profile_control_install": ("Profile-control install", "prerequisite",
                                 Stage.PROFILE_CONTROL_INSTALL),
    "profile_install": ("Primary profile install", "prerequisite", Stage.PROFILE_INSTALL),
    "workspace_unit": ("Workspace unit and socket checks", "functional",
                        Stage.PROFILE_WORKSPACE_UNIT_ONLY_START),
    "guest_local_first_boot": ("Guest-local workspace first boot", "functional",
                               Stage.PROFILE_VM_START_READINESS),
    "profile_vm_start": ("Production VM readiness", "functional",
                         Stage.PROFILE_VM_START_READINESS),
    "public_profile_verify": ("Public read-only profile verification", "functional",
                               Stage.PROFILE_VM_START_READINESS),
    "native_mcp_store_prepare": ("Native MCP ticket-store preparation", "functional",
                                 Stage.PROFILE_FUNCTIONAL_ACCEPTANCE),
    "noninteractive_guest_exec": ("Noninteractive guest execution", "functional",
                                   Stage.PROFILE_FUNCTIONAL_ACCEPTANCE),
    "guest_timeout": ("Guest GNU timeout qualification", "functional",
                      Stage.PROFILE_FUNCTIONAL_ACCEPTANCE),
    "named_profile_development": ("Assigned-workspace Node/npm development smoke",
                                  "functional", Stage.PROFILE_FUNCTIONAL_ACCEPTANCE),
    "interactive_ssh": ("Interactive SSH session", "functional",
                        Stage.PROFILE_INTERACTIVE_SSH),
    "interactive_tui": ("Interactive TUI route", "functional", Stage.PROFILE_TUI),
    "workspace_coherence": ("Immediate workspace coherence", "functional",
                            Stage.PROFILE_FUNCTIONAL_ACCEPTANCE),
    "workspace_persistence": ("Workspace persistence across restart", "functional",
                               Stage.PROFILE_FUNCTIONAL_ACCEPTANCE),
    "peer_profile_install": ("Peer profile install", "functional", Stage.PROFILE_INSTALL),
    "peer_resource_check": ("Initial peer-resource denial check", "functional",
                            Stage.PROFILE_WORKSPACE_SERVICES),
    "populated_mcp_update": ("Populated MCP store update persistence",
                             "functional", Stage.PROFILE_FUNCTIONAL_ACCEPTANCE),
    "profile_functional": ("Named-profile functional acceptance", "functional",
                           Stage.PROFILE_FUNCTIONAL_ACCEPTANCE),
    "workspace_services": ("Workspace-services functional acceptance", "functional",
                            Stage.PROFILE_WORKSPACE_SERVICES),
    "proc_security": ("Workspace proc observer security acceptance", "security",
                      Stage.PROFILE_WORKSPACE_PROC_SECURITY),
    "cleanup": ("Disposable profile cleanup", "cleanup", Stage.PROFILE_FINAL_CLEANUP),
}
PROFILE_SUMMARY_STAGE_ORDER = tuple(PROFILE_SUMMARY_STAGE_SPECS)
PROFILE_SUMMARY_STAGE_DEPENDENCIES = {
    "profile_signature": ("preflight",),
    "candidate_install": ("profile_signature",),
    "host_enrollment": ("candidate_install",),
    "profile_control_install": ("host_enrollment",),
    "profile_install": ("profile_control_install",),
    "workspace_unit": ("profile_install",),
    "guest_local_first_boot": ("profile_install", "workspace_unit"),
    "public_profile_verify": ("profile_vm_start",),
    "native_mcp_store_prepare": ("profile_vm_start",),
    "noninteractive_guest_exec": ("profile_vm_start",),
    "guest_timeout": ("profile_vm_start", "noninteractive_guest_exec"),
    "named_profile_development": ("profile_vm_start",),
    "interactive_ssh": ("profile_vm_start",),
    "interactive_tui": ("profile_vm_start",),
    "workspace_coherence": ("profile_vm_start",),
    "workspace_persistence": ("profile_vm_start",),
    "peer_profile_install": ("profile_vm_start",),
    "profile_vm_start": ("workspace_unit", "guest_local_first_boot"),
    "peer_resource_check": ("peer_profile_install",),
    "populated_mcp_update": ("profile_vm_start", "native_mcp_store_prepare"),
    "workspace_services": ("workspace_unit",),
    "proc_security": ("workspace_unit",),
    "profile_functional": (
        "profile_vm_start", "public_profile_verify", "native_mcp_store_prepare",
        "guest_local_first_boot",
        "noninteractive_guest_exec",
        "guest_timeout", "named_profile_development", "interactive_ssh",
        "interactive_tui", "workspace_coherence", "workspace_persistence",
        "peer_resource_check", "populated_mcp_update",
    ),
}
PROFILE_SUMMARY_REPORT_LIMIT = 16 * 1024
# Each lane performs five accepted workspace descriptor observations and two
# successful bidirectional workspace namespace/confinement probes.
PROFILE_PROC_SECURITY_LANE_CHECKS = {
    "named-profile": {"descriptor": 5, "namespace": 2},
    "workspace-services-only": {"descriptor": 5, "namespace": 2},
}


class ProfileProcEvidenceError(RuntimeError):
    """A validated proc outcome that cannot qualify, or malformed evidence."""

    def __init__(self, message: str, *, status: str = "invalid"):
        self.status = status
        super().__init__(message)


class ProfileWorkspaceCoherenceError(RuntimeError):
    """Completed host/guest workspace operations were not immediately coherent."""


class ProfileWorkspaceSecurityError(RuntimeError):
    """Workspace ownership, type, permission, or authorization contract failed."""


class ProfileWorkspaceEvidenceInvalid(RuntimeError):
    """A workspace observer response was malformed and cannot be trusted."""


class ProfileGuestExecError(RuntimeError):
    """A public guest exec failed, retaining bounded status and stream evidence."""

    def __init__(self, message: str, *, route_status: int | None,
                 stdout: bytes = b"", stderr: bytes = b"",
                 local_transport_deadline: bool = False):
        self.route_status = route_status
        self.stdout = stdout
        self.stderr = stderr
        self.local_transport_deadline = local_transport_deadline
        super().__init__(message)


@contextlib.contextmanager
def gha_group(label: str):
    """Emit an opt-in GitHub Actions log group with a fixed, safe label."""
    enabled = (os.environ.get("GITHUB_ACTIONS") == "true"
               and os.environ.get("LM_CI_GHA_GROUPS") == "1")
    if enabled:
        try:
            print(f"::group::{label}", flush=True)
        except (OSError, BrokenPipeError):
            enabled = False
    try:
        yield
    finally:
        if enabled:
            try:
                print("::endgroup::", flush=True)
            except (OSError, BrokenPipeError):
                pass


def _profile_summary_reason(value: object) -> str:
    text = STAGE_REPORTING.sanitize_output(str(value or "")[:2048], limit=200)
    return text.replace("\r", " ").replace("\n", " ") or "[no detail]"


def record_profile_stage(stage: str, status: str, *, reason: str,
                         duration_ms: int | None = None, emit: bool = True) -> None:
    """Record one allowlisted acceptance outcome for the parent summary."""
    if (stage not in PROFILE_SUMMARY_STAGE_SPECS
            or status not in ("PASS", "FAIL", "NOT RUN")
            or (duration_ms is not None
                and (type(duration_ms) is not int or duration_ms < 0))):
        raise ValueError("profile acceptance stage outcome is invalid")
    _label, category, _stage_ref = PROFILE_SUMMARY_STAGE_SPECS[stage]
    record = {
        "stage": stage, "category": category, "status": status,
        "reason": _profile_summary_reason(reason),
        "duration_ms": duration_ms,
    }
    previous = PROFILE_SUMMARY_STAGES.get(stage)
    if stage == "proc_security" and PROFILE_PROC_SECURITY_FAILED:
        record["status"] = "FAIL"
        if PROFILE_PROC_SECURITY_ERROR:
            record["reason"] = PROFILE_PROC_SECURITY_ERROR
        previous = None
    if previous is not None and stage == "proc_security" and previous.get("status") == "FAIL":
        record["status"] = "FAIL"
        record["reason"] = previous.get("reason", record["reason"])
    PROFILE_SUMMARY_STAGES[stage] = record
    if emit:
        try:
            print("profile_acceptance_stage=" + json.dumps(
                record, sort_keys=True, separators=(",", ":")), flush=True)
        except (OSError, BrokenPipeError):
            pass


@contextlib.contextmanager
def profile_acceptance_stage(stage: str, *, reason: str = "completed",
                             report_timing: bool = True):
    """Time a stable acceptance stage and retain its result without masking errors."""
    if stage not in PROFILE_SUMMARY_STAGE_SPECS:
        raise ValueError("profile acceptance stage is not registered")
    label, _category, stage_ref = PROFILE_SUMMARY_STAGE_SPECS[stage]
    started = time.monotonic()
    timer = STAGE_REPORTING.StageTimer() if report_timing else None
    with gha_group(label):
        try:
            if timer is not None:
                try:
                    timer.start_stage(stage_ref)
                except BaseException:
                    timer = None
            yield
        except BaseException as error:
            if timer is not None:
                try:
                    timer.end_stage(stage_ref, started, "FAIL")
                except BaseException:
                    pass
            duration = max(0, round((time.monotonic() - started) * 1000))
            record_profile_stage(stage, "FAIL", reason=f"{type(error).__name__}: {error}",
                                 duration_ms=duration)
            raise
        else:
            if timer is not None:
                try:
                    timer.end_stage(stage_ref, started, "PASS")
                except BaseException:
                    pass
            duration = max(0, round((time.monotonic() - started) * 1000))
            record_profile_stage(stage, "PASS", reason=reason, duration_ms=duration)


def record_proc_security(status: str, reason: str, *, duration_ms: int = 0,
                         check: str | None = None) -> None:
    """Record a proc result without treating a partial success as aggregate PASS."""
    global PROFILE_PROC_SECURITY_FAILED, PROFILE_PROC_SECURITY_ERROR
    global PROFILE_PROC_SECURITY_FAILURE_STATUS
    global PROFILE_PROC_SECURITY_DURATION_MS
    if check is not None and check not in PROFILE_PROC_SECURITY_CHECKS:
        raise ValueError("proc security check kind is not registered")
    if (type(status) is not str
            or status not in PROFILE_OBSERVER.PROC_OBSERVATION_STATUSES):
        status = "invalid"
        reason = "observer_status_unclassifiable"
    PROFILE_PROC_SECURITY_DURATION_MS += max(0, duration_ms)
    if status == "accepted":
        if check is not None:
            PROFILE_PROC_SECURITY_CHECKS[check] += 1
        if PROFILE_PROC_SECURITY_FAILED:
            record_profile_stage(
                "proc_security", "FAIL", reason=PROFILE_PROC_SECURITY_ERROR,
                duration_ms=PROFILE_PROC_SECURITY_DURATION_MS)
        return
    if not PROFILE_PROC_SECURITY_FAILED:
        PROFILE_PROC_SECURITY_FAILED = True
        PROFILE_PROC_SECURITY_FAILURE_STATUS = status
        if status == "unavailable":
            PROFILE_PROC_SECURITY_ERROR = _profile_summary_reason(
                f"observer unavailable/inconclusive: {reason}")
        elif status == "rejected":
            PROFILE_PROC_SECURITY_ERROR = _profile_summary_reason(
                f"proc qualification predicate rejected: {reason}")
        elif status == "ambiguous":
            PROFILE_PROC_SECURITY_ERROR = _profile_summary_reason(
                f"multiple qualifying views: {reason}")
        elif status == "violation":
            PROFILE_PROC_SECURITY_ERROR = _profile_summary_reason(
                f"observed proc security mismatch: {reason}")
        else:
            PROFILE_PROC_SECURITY_ERROR = _profile_summary_reason(
                f"malformed or unclassifiable proc evidence: {reason}")
    elif status == "violation" and PROFILE_PROC_SECURITY_FAILURE_STATUS != "violation":
        PROFILE_PROC_SECURITY_FAILURE_STATUS = "violation"
        PROFILE_PROC_SECURITY_ERROR = _profile_summary_reason(
            f"observed proc security mismatch: {reason}")
    record_profile_stage(
        "proc_security", "FAIL", reason=PROFILE_PROC_SECURITY_ERROR,
        duration_ms=PROFILE_PROC_SECURITY_DURATION_MS)


def finalize_proc_security(lane: str) -> bool:
    """Publish aggregate PASS only after a lane completed every proc security check."""
    required = PROFILE_PROC_SECURITY_LANE_CHECKS.get(lane)
    if required is None:
        raise ValueError("proc security qualification lane is not registered")
    if PROFILE_PROC_SECURITY_FAILED:
        return False
    if any(PROFILE_PROC_SECURITY_CHECKS[check] != count
           for check, count in required.items()):
        record_proc_security(
            "invalid",
            "mandatory_proc_security_checks_incomplete:"
            f"descriptor={PROFILE_PROC_SECURITY_CHECKS['descriptor']}/{required['descriptor']},"
            f"namespace={PROFILE_PROC_SECURITY_CHECKS['namespace']}/{required['namespace']}")
        return False
    record_profile_stage(
        "proc_security", "PASS",
        reason="all required proc descriptor and namespace/confinement checks passed",
        duration_ms=PROFILE_PROC_SECURITY_DURATION_MS)
    return True


def _profile_summary_not_applicable() -> dict[str, str]:
    not_applicable = {}
    if PROFILE_JOB_MODE == "workspace-services-only":
        for key in ("profile_vm_start", "noninteractive_guest_exec", "interactive_ssh",
                    "guest_timeout", "interactive_tui", "workspace_coherence",
                    "workspace_persistence", "native_mcp_store_prepare",
                    "guest_local_first_boot",
                    "named_profile_development", "peer_profile_install",
                    "peer_resource_check", "populated_mcp_update", "profile_functional"):
            not_applicable[key] = "workspace-services-only lane"
    else:
        not_applicable["workspace_services"] = "named-profile integration lane"
    return not_applicable


def profile_terminal_outcomes() -> list[dict[str, object]]:
    return STAGE_REPORTING.terminal_stage_outcomes(
        PROFILE_SUMMARY_STAGES, PROFILE_SUMMARY_STAGE_ORDER,
        dependencies=PROFILE_SUMMARY_STAGE_DEPENDENCIES,
        not_applicable=_profile_summary_not_applicable())


def emit_profile_terminal_summary() -> None:
    try:
        STAGE_REPORTING.emit_stage_outcome_summary(
            "profile_acceptance_summary", PROFILE_SUMMARY_STAGES,
            PROFILE_SUMMARY_STAGE_ORDER,
            dependencies=PROFILE_SUMMARY_STAGE_DEPENDENCIES,
            not_applicable=_profile_summary_not_applicable())
    except (OSError, ValueError) as error:
        print(f"profile_terminal_summary=unavailable ({type(error).__name__})",
              file=sys.stderr, flush=True)


def _summary_status(stage: str) -> tuple[str, str, int | None]:
    if stage not in PROFILE_SUMMARY_STAGE_SPECS:
        raise ValueError("profile acceptance stage is not registered")
    outcomes = profile_terminal_outcomes()
    record = next(item for item in outcomes if item["stage"] == stage)
    return (str(record["status"]), str(record["reason"]),
            record.get("duration_ms") if type(record.get("duration_ms")) is int else None)


def _mandatory_functional_failure() -> tuple[str, str, int | None] | None:
    """Return the earliest reached mandatory functional failure, if any."""
    reached = (("preflight", "profile_signature", "candidate_install", "host_enrollment",
                "profile_control_install", "profile_install", "workspace_unit", "workspace_services")
               if PROFILE_JOB_MODE == "workspace-services-only" else
               ("preflight", "profile_signature", "candidate_install", "host_enrollment",
                 "profile_control_install", "profile_install", "workspace_unit",
                 "guest_local_first_boot",
                 "profile_vm_start", "native_mcp_store_prepare",
                "noninteractive_guest_exec", "guest_timeout", "named_profile_development",
                "interactive_ssh", "interactive_tui",
                "workspace_coherence", "workspace_persistence", "peer_profile_install",
                "peer_resource_check", "populated_mcp_update",
                "profile_functional"))
    for key in reached:
        record = PROFILE_SUMMARY_STAGES.get(key)
        if record is not None and record.get("status") == "FAIL":
            return ("FAIL", str(record.get("reason", "mandatory functional stage failed")),
                    record.get("duration_ms")
                    if type(record.get("duration_ms")) is int else None)
    return None


def _functional_summary_status(stage: str) -> tuple[str, str, int | None]:
    """Promote reached mandatory functional failures without marking later work run."""
    failure = _mandatory_functional_failure()
    if failure is not None:
        return failure
    status = _summary_status(stage)
    return status


def _profile_unit_role(unit: object) -> str | None:
    if not isinstance(unit, str) or PROFILE_UNIT_RE.fullmatch(unit) is None:
        return None
    if PROFILE_VM_UNIT_RE.fullmatch(unit) is not None:
        return "vm"
    for role in ("proxy", "workspace", "metrics"):
        if unit.endswith(f"-{role}.service"):
            return role
    return None


def _profile_unit_diagnostic_prefix(unit: str) -> str:
    role = _profile_unit_role(unit)
    if role is None:
        raise ValueError("unit is not a generated named-profile service")
    return "workspace" if role == "workspace" else f"profile_{role}"


def _markdown_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("&", "&amp;") \
        .replace("<", "&lt;").replace(">", "&gt;").replace("|", "\\|") \
        .replace("`", "&#96;").replace("[", "\\[").replace("]", "\\]")


def render_profile_step_summary() -> str:
    """Render concise functional/security outcomes, never raw process output."""
    functional_key = ("workspace_services" if PROFILE_JOB_MODE == "workspace-services-only"
                      else "profile_functional")
    functional, _functional_reason, _ = _functional_summary_status(functional_key)
    security, _security_reason, _ = _summary_status("proc_security")
    lines = [
        "## VM workspace/profile acceptance",
        "",
        f"- Functional acceptance: **{functional}**",
        f"- Workspace proc security acceptance: **{security}**",
        "",
        "| Stage | Class | Result | Duration | Reason |",
        "| --- | --- | --- | ---: | --- |",
    ]
    for key, (label, category, _stage_ref) in PROFILE_SUMMARY_STAGE_SPECS.items():
        status, reason, duration = _summary_status(key)
        duration_text = "—" if duration is None else f"{duration / 1000:.3f}s"
        lines.append("| " + " | ".join((
            _markdown_escape(label), category, status, duration_text,
            _markdown_escape(reason))) + " |")
    return "\n".join(lines) + "\n"


def render_profile_cleanup_summary() -> str:
    """Render only the always-run cleanup outcome, including after the main report."""
    status, reason, duration = _summary_status("cleanup")
    duration_text = "unmeasured" if duration is None else f"{duration / 1000:.3f}s"
    return ("### Disposable profile cleanup\n\n"
            f"- Result: **{status}**\n"
            f"- Duration: {duration_text}\n"
            f"- Outcome: {_markdown_escape(reason)}\n\n")


def write_profile_step_summary(*, fallback: bool = False) -> None:
    """Append the main report or the compact always-run cleanup outcome."""
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "")
    if not summary_path:
        return
    try:
        path = pathlib.Path(summary_path)
        if not path.is_absolute():
            raise ValueError("GitHub step summary path is not absolute")
        info = os.lstat(path)
        if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_nlink != 1 or info.st_uid != os.geteuid()):
            raise ValueError("GitHub step summary target is not a private regular file")
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            current = os.fstat(fd)
            if not stat.S_ISREG(current.st_mode) or current.st_nlink != 1:
                raise ValueError("GitHub step summary changed during open")
            payload = (render_profile_cleanup_summary() if fallback
                       else render_profile_step_summary()).encode("utf-8")
            if len(payload) > 12 * 1024:
                raise ValueError("GitHub step summary exceeds its fixed bound")
            view = memoryview(payload)
            while view:
                count = os.write(fd, view)
                if count <= 0:
                    raise OSError("GitHub step summary write made no progress")
                view = view[count:]
            os.fsync(fd)
        finally:
            os.close(fd)
        label = "cleanup_outcome" if fallback else "written"
        print(f"profile_step_summary={label}", flush=True)
    except (OSError, ValueError) as error:
        print(f"profile_step_summary=unavailable ({type(error).__name__})",
              file=sys.stderr, flush=True)
        if os.environ.get("GITHUB_ACTIONS") == "true":
            print("::warning title=VM acceptance summary unavailable::"
                  "The detailed machine-readable outcome remains authoritative.",
                  flush=True)


def validate_stage_report_path(value: str | None) -> pathlib.Path | None:
    if value is None:
        return None
    if not isinstance(value, str) or not pathlib.Path(value).is_absolute():
        raise ValueError("stage report path must be absolute")
    runner_temp = os.environ.get("RUNNER_TEMP", "")
    if not runner_temp or not pathlib.Path(runner_temp).is_absolute():
        raise ValueError("stage report requires an absolute RUNNER_TEMP")
    path = pathlib.Path(value)
    try:
        root = pathlib.Path(runner_temp).resolve(strict=True)
        parent = path.parent.resolve(strict=True)
    except RuntimeError as error:
        raise ValueError("stage report path contains a symlink loop") from error
    try:
        parent.relative_to(root)
    except ValueError as error:
        raise ValueError("stage report path must remain under RUNNER_TEMP") from error
    if path.name != "profile-stage-report.json":
        raise ValueError("stage report filename is not registered")
    try:
        os.lstat(path)
    except FileNotFoundError:
        return path
    raise ValueError("stage report target already exists")


def _write_stage_report(path: pathlib.Path | None) -> None:
    if path is None:
        return
    # A child may merge into a parent summary. Terminal rendering synthesizes
    # NOT RUN/N/A for every stage in the lane, including stages owned by the
    # parent, so the handoff must contain only outcomes actually recorded here.
    outcomes = [PROFILE_SUMMARY_STAGES[key]
                for key in PROFILE_SUMMARY_STAGE_ORDER
                if key in PROFILE_SUMMARY_STAGES]
    data = {
        "schema": 1,
        "stages": [
            {**record,
             "category": PROFILE_SUMMARY_STAGE_SPECS[record["stage"]][1]}
            for record in outcomes
        ],
    }
    payload = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(payload) > PROFILE_SUMMARY_REPORT_LIMIT:
        raise ValueError("profile stage report exceeds its fixed bound")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        view = memoryview(payload)
        while view:
            count = os.write(fd, view)
            if count <= 0:
                raise OSError("profile stage report write made no progress")
            view = view[count:]
        os.fchmod(fd, 0o600)
        os.fsync(fd)
    finally:
        os.close(fd)


def _merge_stage_report(path: pathlib.Path) -> None:
    global PROFILE_PROC_SECURITY_FAILED, PROFILE_PROC_SECURITY_ERROR
    info = os.lstat(path)
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_nlink != 1 or info.st_size > PROFILE_SUMMARY_REPORT_LIMIT
            or info.st_uid != os.geteuid()):
        raise ValueError("enrolled stage report has unsafe metadata")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        raw_bytes = bytearray()
        while len(raw_bytes) <= PROFILE_SUMMARY_REPORT_LIMIT:
            block = os.read(
                fd, min(4096, PROFILE_SUMMARY_REPORT_LIMIT + 1 - len(raw_bytes)))
            if not block:
                break
            raw_bytes.extend(block)
    finally:
        os.close(fd)
    raw = bytes(raw_bytes)
    if len(raw) > PROFILE_SUMMARY_REPORT_LIMIT:
        raise ValueError("enrolled stage report exceeds its fixed bound")
    value = json.loads(raw)
    if (type(value) is not dict or value.get("schema") != 1
            or not isinstance(value.get("stages"), list)
            or len(value["stages"]) > len(PROFILE_SUMMARY_STAGE_SPECS)):
        raise ValueError("enrolled stage report is malformed")
    if type(value.get("schema")) is not int:
        raise ValueError("enrolled stage report schema is malformed")
    seen: set[str] = set()
    for record in value["stages"]:
        if type(record) is not dict:
            raise ValueError("enrolled stage report contains an invalid outcome")
        key = record.get("stage")
        if type(key) is not str or key not in PROFILE_SUMMARY_STAGE_SPECS:
            raise ValueError("enrolled stage report contains an invalid outcome")
        if (key in seen or record.get("status") not in ("PASS", "FAIL", "NOT RUN")
                or record.get("category") != PROFILE_SUMMARY_STAGE_SPECS[key][1]
                or type(record.get("reason")) is not str
                or len(record["reason"].encode("utf-8")) > 512
                or (record.get("duration_ms") is not None
                    and (type(record.get("duration_ms")) is not int
                         or record["duration_ms"] < 0))):
            raise ValueError("enrolled stage report contains an invalid outcome")
        seen.add(key)
        if key == "proc_security" and record["status"] == "FAIL":
            PROFILE_PROC_SECURITY_FAILED = True
            PROFILE_PROC_SECURITY_ERROR = _profile_summary_reason(record["reason"])
            record_profile_stage(
                key, "FAIL", reason=PROFILE_PROC_SECURITY_ERROR,
                duration_ms=record.get("duration_ms"), emit=False)
        else:
            record_profile_stage(
                key, record["status"], reason=record["reason"],
                duration_ms=record.get("duration_ms"), emit=False)


def run(argv: list[str], *, timeout: int = 60, check: bool = True,
        env: dict[str, str] | None = None, reporter=None, stage: Stage | None = None,
        diagnostic_stage: str | None = None,
        progress_interval: float = 0, progress=None,
        capture_diagnostics: bool = False,
        kill_after: float = 0) -> subprocess.CompletedProcess:
    global PROFILE_LAST_COMMAND, PROFILE_LAST_COMMAND_STAGE, PROFILE_LAST_COMMAND_RESULT
    global PROFILE_LAST_COMMAND_SEQUENCE
    global PROFILE_QUALIFICATION_PHASE
    PROFILE_LAST_COMMAND_SEQUENCE += 1
    PROFILE_LAST_COMMAND = list(argv)
    PROFILE_LAST_COMMAND_STAGE = (
        diagnostic_stage if diagnostic_stage is not None
        else stage.value if stage is not None else None)
    PROFILE_LAST_COMMAND_RESULT = None
    if diagnostic_stage is not None:
        PROFILE_QUALIFICATION_PHASE = diagnostic_stage
    elif stage is not None:
        PROFILE_QUALIFICATION_PHASE = stage.value
    try:
        if capture_diagnostics:
            result = STAGE_REPORTING.run_process(
                argv, timeout=timeout, capture=True, stream=True,
                output_limit=SINGLETON_CI.DIAGNOSTIC_CAPTURE_LIMIT,
                reporter=reporter, stage=stage, operation=pathlib.Path(argv[0]).name,
                progress_interval=progress_interval, progress=progress, env=env,
                kill_after=kill_after)
            for name in ("stdout", "stderr"):
                value = getattr(result, name)
                if isinstance(value, bytes):
                    setattr(result, name, value.decode("utf-8", "replace"))
            PROFILE_LAST_COMMAND_RESULT = {
                "returncode": result.returncode,
                "stdout": result.stdout or "",
                "stderr": result.stderr or "",
                "truncated": bool(getattr(result, "output_truncated", False)),
            }
        else:
            if kill_after:
                raise ValueError("graceful timeout escalation requires diagnostic capture")
            result = SINGLETON_CI.run(
                argv, timeout=timeout, check=False, capture=False, stream=True, env=env,
                reporter=reporter, stage=stage, progress_interval=progress_interval,
                progress=progress)
            PROFILE_LAST_COMMAND_RESULT = {
                "returncode": result.returncode, "stdout": None, "stderr": None,
                "truncated": False,
            }
    except subprocess.TimeoutExpired as error:
        PROFILE_LAST_COMMAND_RESULT = {
            "returncode": None,
            "stdout": error.stdout.decode("utf-8", "replace")
            if isinstance(error.stdout, bytes) else error.stdout,
            "stderr": error.stderr.decode("utf-8", "replace")
            if isinstance(error.stderr, bytes) else error.stderr,
            "timeout": timeout,
        }
        raise
    if check and result.returncode:
        raise RuntimeError(f"command failed ({result.returncode}): {shlex.join(argv)}")
    return result


def run_public_cli_approved(arguments: list[str], *, env: dict[str, str] | None = None,
                            timeout: int = 1800, check: bool = True,
                            required_confirmation: str | None = None,
                            stage_callback=None,
                            lab_path: pathlib.Path | None = None,
                            profile_cleanup_identity: dict | None = None
                            ) -> subprocess.CompletedProcess:
    """Drive only the public CLI's visible yes/no or exact profile-removal prompt."""
    global PROFILE_LAST_COMMAND, PROFILE_LAST_COMMAND_STAGE, PROFILE_LAST_COMMAND_RESULT
    argv = [str(REPO / "lab" if lab_path is None else lab_path), "vm", *arguments]
    child_env = os.environ.copy()
    if env is not None:
        child_env.update(env)
    child_env.pop("LM_CI_PROFILE_CLEANUP_IDENTITY", None)
    if profile_cleanup_identity is not None:
        if len(arguments) < 2 or arguments[0] != "profile" or arguments[1] != "remove":
            raise RuntimeError("profile cleanup identity is supported only for public remove")
        child_env["LM_CI_PROFILE_CLEANUP_IDENTITY"] = profile_cleanup_identity_json(
            profile_cleanup_identity)
    child_env.setdefault("TERM", "xterm-256color")
    started = time.monotonic()
    PROFILE_LAST_COMMAND = argv
    PROFILE_LAST_COMMAND_STAGE = PROFILE_QUALIFICATION_PHASE
    PROFILE_LAST_COMMAND_RESULT = None
    pid, master = pty.fork()
    if pid == 0:
        os.execve(argv[0], argv, child_env)
    output = bytearray()
    answers: set[str] = set()
    reported_stages: set[tuple[str, str]] = set()
    status = None
    master_eof = False
    try:
        while time.monotonic() - started < timeout:
            ready, _, _ = select.select([] if master_eof else [master], [], [], 0.1)
            if ready:
                try:
                    block = os.read(master, 65536)
                except OSError as error:
                    if error.errno == errno.EIO:
                        block = b""
                    else:
                        raise
                if block:
                    output.extend(block)
                    if len(output) > 2 * 1024 * 1024:
                        raise RuntimeError("public VM CLI produced oversized terminal output")
                    os.write(sys.stdout.fileno(), block)
                    text = output.decode("utf-8", "replace")
                    confirmation_patterns = (
                        ("bootstrap", r"Approve profile-control bootstrap for ([0-9a-f]{40})\? \[y/N\] "),
                        ("update", r"Approve profile-control update for ([0-9a-f]{40})\? \[y/N\] "),
                        ("unbootstrap:remove", r"Proceed to remove the reviewed profile-control host assets\? \[y/N\] "),
                        ("unbootstrap:recover", r"Proceed to resume interrupted cleanup transaction ([0-9a-f]{32})\? \[y/N\] "),
                    )
                    for label, pattern in confirmation_patterns:
                        match = re.search(pattern, text)
                        if match:
                            confirmation = label + (":" + match.group(1) if match.lastindex else "")
                            if confirmation not in answers:
                                answers.add(confirmation)
                                os.write(master, b"y\n")
                    for name, stage_status in re.findall(
                            r"profile_bootstrap_stage=([a-z_]+):(START|PASS|FAIL)", text):
                        event = (name, stage_status)
                        if event not in reported_stages:
                            reported_stages.add(event)
                            if stage_callback is not None:
                                stage_callback(name, stage_status)
                    match = re.search(r"Type remove ([a-z][a-z0-9-]{0,31}) to confirm: ", text)
                    if match and "profile-remove:" + match.group(1) not in answers:
                        confirmation = "profile-remove:" + match.group(1)
                        answers.add(confirmation)
                        os.write(master, f"remove {match.group(1)}\n".encode("ascii"))
                    if "password for " in text.casefold() or "password:" in text.casefold():
                        raise RuntimeError("hosted public CLI unexpectedly requested a sudo password")
                else:
                    # Linux reports PTY closure as EIO, which is normal after
                    # the child exits. Keep polling its status rather than
                    # mistaking EOF for a timeout.
                    master_eof = True
            if status is None and master_eof:
                waited, child_status = os.waitpid(pid, os.WNOHANG)
                if waited:
                    status = child_status
            if status is not None and master_eof:
                break
        if status is None or not master_eof:
            raise subprocess.TimeoutExpired(argv, timeout, output=bytes(output))
    finally:
        if status is None:
            _terminate_profile_interactive_ssh(pid)
        os.close(master)
    returncode = os.waitstatus_to_exitcode(status)
    result = subprocess.CompletedProcess(argv, returncode, bytes(output), b"")
    PROFILE_LAST_COMMAND_RESULT = {
        "returncode": returncode,
        "stdout": SINGLETON_CI.sanitize_diagnostic_output(
            bytes(output).decode("utf-8", "replace"))[:PROFILE_DIAGNOSTIC_LIMIT],
        "stderr": "",
        "truncated": False,
    }
    if returncode and stage_callback is not None:
        active_stages = [name for name, stage_status in reported_stages
                         if stage_status == "START"
                         and (name, "PASS") not in reported_stages
                         and (name, "FAIL") not in reported_stages]
        if active_stages:
            stage_callback(active_stages[-1], "FAIL")
    if required_confirmation is not None and not any(
            answer == required_confirmation or answer.startswith(required_confirmation + ":")
            for answer in answers):
        raise RuntimeError(f"public VM CLI did not request required {required_confirmation} approval")
    if check and returncode:
        detail = SINGLETON_CI.sanitize_diagnostic_output(
            bytes(output).decode("utf-8", "replace"))[:500]
        raise RuntimeError(f"public VM CLI returned {returncode}: {detail}")
    return result


def require_public_unbootstrap_refusal_while_active(instances) -> None:
    """Prove the public teardown route refuses without disturbing active fixtures."""
    before = {}
    for instance in instances:
        mapping = pathlib.Path("/etc/little-mester-vm/profiles") / instance.name / "profile.json"
        before[instance.name] = SINGLETON_CI.protected_file_bytes(mapping, limit=1024 * 1024)
    result = run_public_cli_approved(["unbootstrap", "--apply"],
                                     timeout=60, check=False)
    output = result.stdout.decode("utf-8", "replace")
    require(result.returncode != 0 and "unbootstrap refused" in output,
            "public unbootstrap did not refuse while named-profile services remained")
    for instance in instances:
        require(SINGLETON_CI.service_state(instance.workspace_unit).get("ActiveState") == "active",
                f"refused unbootstrap disturbed active fixture {instance.name}")
        mapping = pathlib.Path("/etc/little-mester-vm/profiles") / instance.name / "profile.json"
        require(SINGLETON_CI.protected_file_bytes(mapping, limit=1024 * 1024)
                == before[instance.name],
                f"refused unbootstrap changed {instance.name} profile metadata")
    print("profile_unbootstrap_active_refusal=PASS profiles_and_services_preserved=true",
          flush=True)


def _protected_snapshot(paths) -> dict[pathlib.Path, tuple[dict[str, int] | None, str | None]]:
    snapshot = {}
    for raw_path in paths:
        path = pathlib.Path(raw_path)
        info = SINGLETON_CI.protected_path_lstat(path)
        digest = None
        if info is not None:
            if stat.S_ISREG(info["mode"]):
                payload = SINGLETON_CI.protected_file_bytes(path, limit=2 * 1024 * 1024)
                digest = hashlib.sha256(payload).hexdigest()
            elif stat.S_ISDIR(info["mode"]):
                # Child creation/removal legitimately changes directory nlink
                # and size during teardown/rebootstrap; preserve its identity,
                # ownership, and permissions instead.
                info = {key: info[key] for key in (
                    "device", "inode", "uid", "gid", "mode")}
        snapshot[path] = (info, digest)
    return snapshot


def qualify_public_profile_control_teardown(
        *, sha: str, profile_names: tuple[str, ...], workspace_paths: list[pathlib.Path]) -> None:
    """Remove exact disposable profiles, unbootstrap, then publicly rebootstrap."""
    global PROFILE_QUALIFICATION_PHASE
    PROFILE_QUALIFICATION_PHASE = "profile_public_control_teardown"
    trust_before = SINGLETON_CI.protected_file_bytes(TRUST_KEY, limit=4096)
    private_identity = pathlib.Path(
        "/etc/little-mester-vm-development/profile-control-ed25519.pem")
    shared_paths = (
        CONTROL.PROFILE_VIRTIOFS_ROOT_RECIPE,
        CONTROL.PROFILE_VIRTIOFS_ROOT,
        pathlib.Path("/usr/lib/little-mester-vm/runtime-root.py"),
        pathlib.Path("/usr/lib/little-mester-vm/vm-code-lock.py"),
        CI_INSTALL_PARENT / sha,
        pathlib.Path("/usr/libexec"),
        *(
            pathlib.Path("/etc/systemd/system") / unit
            for unit in PROFILE_INSTALLER.SYSTEM_UNITS
        ),
        PROFILE_PROBE_PARENT,
    )
    preserved = _protected_snapshot(shared_paths)
    sentinels: dict[pathlib.Path, bytes] = {}
    for index, workspace in enumerate(dict.fromkeys(workspace_paths)):
        require(workspace.is_dir(), f"profile workspace disappeared before removal: {workspace}")
        marker = workspace / ".profile-unbootstrap-preservation"
        payload = f"preserve:{sha}:{index}\n".encode("ascii")
        fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            os.write(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        sentinels[marker] = payload

    for name in profile_names:
        identity = registered_profile_cleanup_identity(name, os.getuid(), sha)
        run_public_cli_approved(
            ["profile", "remove", name], timeout=180,
            required_confirmation=f"profile-remove:{name}",
            profile_cleanup_identity=identity)
        mapping_dir = pathlib.Path("/etc/little-mester-vm/profiles") / name
        require(SINGLETON_CI.protected_path_lstat(mapping_dir) is None,
                f"public profile removal retained the protected mapping for {name}")
        instance = CONTROL._instance(name, os.getuid(), sha)
        for unit in (instance.vm_unit, instance.proxy_unit,
                     instance.workspace_unit, instance.metrics_unit):
            require(SINGLETON_CI.protected_path_lstat(
                pathlib.Path("/etc/systemd/system") / unit) is None,
                f"public profile removal retained a disposable service unit: {unit}")
    for marker, payload in sentinels.items():
        require(marker.read_bytes() == payload,
                f"public profile removal changed assigned workspace data: {marker.parent}")
    empty_profiles = run([str(REPO / "lab"), "vm", "profiles", "list"],
                         timeout=30, capture_diagnostics=True)
    require(all(name not in empty_profiles.stdout for name in profile_names),
            "public profile list retained a removed disposable profile")

    PROFILE_QUALIFICATION_PHASE = "profile_unbootstrap_preview"
    preview = run_public_cli_approved(["unbootstrap", "--preview"], timeout=60)
    try:
        text = preview.stdout.decode("utf-8", "replace")
        start = text.index("{")
        plan, _end = json.JSONDecoder().raw_decode(text[start:])
    except (UnicodeError, ValueError) as error:
        raise RuntimeError("public unbootstrap preview did not return a JSON plan") from error
    require(plan.get("status") == "ready"
            and re.fullmatch(r"[0-9a-f]{64}", plan.get("plan_sha256", "")) is not None,
            "public unbootstrap preview did not report a fresh authorized plan")
    require(any(action.get("path") == str(TRUST_KEY)
                and action.get("action", "").startswith("preserve-")
                for action in plan.get("actions", [])),
            "unbootstrap preview does not promise to preserve enrolled development trust")
    PROFILE_QUALIFICATION_PHASE = "profile_unbootstrap_apply"
    run_public_cli_approved(
        ["unbootstrap", "--apply"], timeout=180,
        required_confirmation="unbootstrap:remove")

    for path in (CONTROL_HELPER, CONTROL_SUDOERS, OWNER_RECORD):
        require(SINGLETON_CI.protected_path_lstat(path) is None,
                f"public unbootstrap retained owned profile-control host asset: {path}")
    require(SINGLETON_CI.protected_file_bytes(TRUST_KEY, limit=4096) == trust_before,
            "public unbootstrap changed or removed enrolled development trust")
    require(all(marker.read_bytes() == payload for marker, payload in sentinels.items()),
            "unbootstrap changed retained assigned workspace data")
    require(_protected_snapshot(shared_paths) == preserved,
            "public unbootstrap changed shared infrastructure, the legacy VM, or its runtime")
    identity_metadata = run([
        "/usr/bin/sudo", "-n", "/usr/bin/stat", "--format=%u:%g:%a:%F", "--",
        "/etc/little-mester-vm-development", str(private_identity)],
        timeout=15, capture_diagnostics=True).stdout.splitlines()
    require(identity_metadata == ["0:0:700:directory", "0:0:600:regular file"],
            "public unbootstrap removed or weakened the root-only development signer")
    print("profile_unbootstrap=PASS profiles_removed=true trust_preserved=true "
          "workspace_and_shared_infrastructure_preserved=true", flush=True)

    PROFILE_QUALIFICATION_PHASE = "profile_public_control_rebootstrap"
    run_public_cli_approved(
        ["bootstrap"], timeout=1800, required_confirmation="bootstrap")
    require(SINGLETON_CI.protected_file_bytes(TRUST_KEY, limit=4096) == trust_before,
            "public rebootstrap silently rotated enrolled development trust")
    restored = run([str(REPO / "lab"), "vm", "profiles", "list"],
                   timeout=30, capture_diagnostics=True)
    require(all(name not in restored.stdout for name in profile_names),
            "public profile catalog is not empty after rebootstrap")
    verify_profile_host_preparation()
    print("profile_rebootstrap=PASS trust_identity_retained=true "
          "subsequent_public_profile_operation=profiles-list", flush=True)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def begin_profile_qualification_attempt(unit: str | None, phase: str) -> None:
    """Separate each attempt's command evidence from earlier qualification work."""
    global PROFILE_QUALIFICATION_ATTEMPT_COMMAND_SEQUENCE
    global PROFILE_QUALIFICATION_ATTEMPT_UNIT
    global PROFILE_QUALIFICATION_PHASE
    PROFILE_QUALIFICATION_ATTEMPT_COMMAND_SEQUENCE = PROFILE_LAST_COMMAND_SEQUENCE
    PROFILE_QUALIFICATION_ATTEMPT_UNIT = unit
    PROFILE_QUALIFICATION_PHASE = phase


def _diagnostic_text(value: object, *, limit: int) -> str:
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    safe = SINGLETON_CI.sanitize_diagnostic_output(str(value or ""))
    return safe.replace("\r", " ").replace("\n", " ")[:limit]


def capture_qualification_failure_snapshot(label: str, error: BaseException, *,
                                           unit: str | None = None) -> dict[str, object]:
    """Copy bounded, sanitized attempt evidence before cleanup can replace it."""
    command_recorded = (
        PROFILE_LAST_COMMAND is not None
        and PROFILE_LAST_COMMAND_SEQUENCE > PROFILE_QUALIFICATION_ATTEMPT_COMMAND_SEQUENCE)
    argv = None
    stage = None
    result_metadata = None
    stdout = stderr = None
    if command_recorded:
        argv = [
            _diagnostic_text(argument, limit=8192)
            for argument in PROFILE_LAST_COMMAND or ()
        ]
        stage = _diagnostic_text(PROFILE_LAST_COMMAND_STAGE, limit=256) or None
        result = PROFILE_LAST_COMMAND_RESULT or {}
        result_metadata = {
            key: result[key] for key in (
                "returncode", "timeout", "timeout_seconds", "timed_out", "truncated")
            if key in result and (result[key] is None or type(result[key]) in (int, float, bool))
        }
        stdout_value = result.get("stdout")
        stderr_value = result.get("stderr")
        merged_value = result.get("merged_output")
        stdout = (_diagnostic_text(stdout_value, limit=8000) or "[empty]"
                  if isinstance(stdout_value, (str, bytes)) else None)
        stderr = (_diagnostic_text(stderr_value, limit=8000) or "[empty]"
                  if isinstance(stderr_value, (str, bytes)) else None)
        merged_output = (_diagnostic_text(merged_value, limit=8000) or "[empty]"
                         if isinstance(merged_value, (str, bytes)) else None)
    else:
        merged_output = None
    selected_unit = unit if unit is not None else PROFILE_QUALIFICATION_ATTEMPT_UNIT
    if _profile_unit_role(selected_unit) is None:
        selected_unit = "unavailable"
    return {
        "label": _diagnostic_text(label, limit=64),
        "phase": _diagnostic_text(PROFILE_QUALIFICATION_PHASE, limit=256) or "unavailable",
        "unit": selected_unit,
        "failure_type": type(error).__name__,
        "failure_message": _diagnostic_text(error, limit=512) or "[empty]",
        "command_recorded": command_recorded,
        "argv": argv,
        "stage": stage,
        "result": result_metadata,
        "stdout": stdout,
        "stderr": stderr,
        "merged_output": merged_output,
    }


def _attach_qualification_failure_snapshots(error: BaseException,
                                            snapshots: list[dict[str, object]]) -> None:
    try:
        existing = getattr(error, "_profile_qualification_failure_snapshots", ())
        combined = []
        seen = set()
        for snapshot in (*snapshots, *existing):
            if id(snapshot) not in seen:
                seen.add(id(snapshot))
                combined.append(snapshot)
        setattr(error, "_profile_qualification_failure_snapshots", combined)
    except (AttributeError, TypeError):
        pass


def _qualification_failure_snapshots(error: BaseException | None) -> list[dict[str, object]]:
    """Collect snapshots from an exception chain without duplicating entries."""
    snapshots: list[dict[str, object]] = []
    seen_errors: set[int] = set()
    seen_snapshots: set[int] = set()
    current = error
    while current is not None and id(current) not in seen_errors:
        seen_errors.add(id(current))
        attached = getattr(current, "_profile_qualification_failure_snapshots", ())
        if isinstance(attached, (list, tuple)):
            for snapshot in attached:
                if isinstance(snapshot, dict) and id(snapshot) not in seen_snapshots:
                    seen_snapshots.add(id(snapshot))
                    snapshots.append(snapshot)
        current = current.__cause__ or current.__context__
    return snapshots


def _qualification_failure_outcomes(error: BaseException | None) -> list[str]:
    current = error
    seen: set[int] = set()
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        outcomes = getattr(current, "_profile_qualification_outcomes", None)
        if isinstance(outcomes, (list, tuple)) and all(isinstance(item, str) for item in outcomes):
            return list(outcomes)
        current = current.__cause__ or current.__context__
    return []


def timed_run(label: Stage, argv: list[str], *, timeout: int,
              env: dict[str, str] | None = None, progress=None,
              check: bool = True, capture_diagnostics: bool = False,
              diagnostic_stage: str | None = None, kill_after: float = 0
              ) -> subprocess.CompletedProcess:
    timer = STAGE_REPORTING.StageTimer()
    with timer.timed_stage(label):
        return run(argv, timeout=timeout, check=check, env=env, reporter=timer,
                   stage=label, progress_interval=15, progress=progress,
                   capture_diagnostics=capture_diagnostics,
                   diagnostic_stage=diagnostic_stage, kill_after=kill_after)


def capture_profile_journal_cursor() -> None:
    """Best-effort global journal boundary for failures before profile units exist."""
    global PROFILE_JOURNAL_CURSOR
    try:
        result = SINGLETON_CI.run(
            SINGLETON_CI.journal_cursor_command(), timeout=10, check=False, capture=True)
        PROFILE_JOURNAL_CURSOR = SINGLETON_CI.parse_journal_cursor(
            result.stdout or "", result.returncode)
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError):
        PROFILE_JOURNAL_CURSOR = None


def assert_absent(path: pathlib.Path) -> None:
    if SINGLETON_CI.protected_path_lstat(path) is not None:
        raise RuntimeError(f"fresh hosted profile target already exists; preserving it: {path}")


def _protected_directory_is_empty(path: pathlib.Path, *, description: str) -> bool:
    """Probe one protected directory entry without exposing names or following links."""
    result = SINGLETON_CI.run(
        ["/usr/bin/sudo", "-n", "/usr/bin/find", "-P", str(path),
         "-mindepth", "1", "-maxdepth", "1", "-printf", "entry\\n", "-quit"],
        timeout=10, check=False, capture=True)
    require(result.returncode == 0,
            f"could not safely inspect retained {description} entries")
    return not result.stdout


def _verify_retained_profile_state_namespaces(state_parent: pathlib.Path) -> None:
    """Accept only the safe empty profile namespace and approved immutable bases."""
    profiles_root = state_parent / "profiles"
    profiles = SINGLETON_CI.protected_path_lstat(profiles_root)
    if profiles is not None:
        require(stat.S_ISDIR(profiles["mode"]) and profiles["uid"] == 0
                and profiles["gid"] == 0 and stat.S_IMODE(profiles["mode"]) == 0o711,
                "retained profile state namespace has unsafe metadata")
        require(_protected_directory_is_empty(
            profiles_root, description="profile state namespace"),
            "preserving unexpected retained per-profile state after cleanup")

    bases_root = state_parent / "bases"
    bases = SINGLETON_CI.protected_path_lstat(bases_root)
    if bases is None:
        return
    require(stat.S_ISDIR(bases["mode"]) and bases["uid"] == 0 and bases["gid"] == 0
            and stat.S_IMODE(bases["mode"]) == 0o755,
            "retained approved-base directory has unsafe metadata")
    approved = set(CONTROL._core().APPROVED_BASE_IMAGES)
    try:
        base_names = set(os.listdir(bases_root))
    except OSError as error:
        raise RuntimeError("could not inspect retained approved-base directory") from error
    require(base_names <= approved,
            "retained approved-base directory contains an unrecognized entry")
    for base_sha in sorted(base_names):
        base_dir = bases_root / base_sha
        base_directory = SINGLETON_CI.protected_path_lstat(base_dir)
        require(base_directory is not None and stat.S_ISDIR(base_directory["mode"])
                and base_directory["uid"] == 0 and base_directory["gid"] == 0
                and stat.S_IMODE(base_directory["mode"]) == 0o755,
                "retained approved-base entry has unsafe directory metadata")
        try:
            entries = set(os.listdir(base_dir))
        except OSError as error:
            raise RuntimeError("could not inspect retained approved-base entry") from error
        require(entries == {"base.qcow2"},
                "retained approved-base entry has unexpected or incomplete files")
        base_path = base_dir / "base.qcow2"
        base_file = SINGLETON_CI.protected_path_lstat(base_path)
        require(base_file is not None and stat.S_ISREG(base_file["mode"])
                and base_file["uid"] == 0 and base_file["gid"] == 0
                and stat.S_IMODE(base_file["mode"]) == 0o444
                and base_file["nlink"] == 1 and base_file["size"] > 0,
                "retained approved base has unsafe file metadata")


def verify_profile_host_preparation(
        state_parent: pathlib.Path = pathlib.Path("/var/lib/little-mester-vm")) -> None:
    """Prove profile enrollment created shared storage, not the fixed singleton VM."""
    state = SINGLETON_CI.protected_path_lstat(state_parent)
    try:
        state_gid = grp.getgrnam("lm-vm").gr_gid
    except KeyError as error:
        raise RuntimeError("profile state parent lm-vm group is unavailable") from error
    require(state is not None and stat.S_ISDIR(state["mode"])
            and not stat.S_ISLNK(state["mode"]) and state["uid"] == 0
            and state["gid"] == state_gid and stat.S_IMODE(state["mode"]) == 0o751,
            "profile state parent does not match root:lm-vm mode 0751")

    for username in ("lm-vm", "lm-vm-proxy", "lm-vm-workspace"):
        try:
            pwd.getpwnam(username)
        except KeyError:
            continue
        raise RuntimeError(
            f"profile-only host preparation unexpectedly installed singleton service account: {username}")

    absent = (
        state_parent / "disk.qcow2",
        state_parent / "seed.iso",
        pathlib.Path("/usr/lib/little-mester-vm/parent-provision.py"),
        *(pathlib.Path("/etc/systemd/system") / unit
          for unit in SYSTEM_ACCEPTANCE.SYSTEM_UNITS),
    )
    for path in absent:
        assert_absent(path)
    _verify_retained_profile_state_namespaces(state_parent)
    print("profile_host_substrate=PASS state_parent=root:lm-vm:0751 "
          "singleton_account=false singleton_units=false singleton_disk=false "
          "singleton_provisioner=false", flush=True)


def assert_kvm() -> None:
    try:
        info = os.stat("/dev/kvm", follow_symlinks=False)
    except OSError as error:
        raise RuntimeError("named profile qualification requires hosted /dev/kvm") from error
    require(stat.S_ISCHR(info.st_mode) and os.access("/dev/kvm", os.R_OK | os.W_OK),
            "named profile qualification requires real readable/writable KVM")


def pty_ssh(env: dict[str, str], *, command_token: str,
            timeout: int = 90, reporter=None) -> dict[str, object]:
    """Prove the public interactive route executes one command and exits cleanly."""
    if re.fullmatch(r"[a-f0-9]{32}", command_token) is None:
        raise RuntimeError("interactive profile SSH command token is invalid")
    command_marker = f"LM_PROFILE_INTERACTIVE_EXECUTED_{command_token}"

    def marker_line(marker: str) -> bytes:
        return f"\n{marker}\n".encode("ascii")

    def write_all(descriptor: int, payload: bytes) -> None:
        view = memoryview(payload)
        while view:
            count = os.write(descriptor, view)
            if count <= 0:
                raise RuntimeError("interactive profile SSH input made no progress")
            view = view[count:]

    pid, master = pty.fork()
    if pid == 0:
        os.execve(str(REPO / "lab"), [str(REPO / "lab"), "vm", "profile", "ssh", PROFILE_NAME], env)
    output = bytearray()
    deadline = time.monotonic() + timeout
    started = time.monotonic()
    next_progress = started + 15
    input_delivered = False
    command_executed = False
    pty_eof = False
    child_reaped = False
    status = None
    try:
        terminal = termios.tcgetattr(master)
        terminal[3] &= ~termios.ECHO
        termios.tcsetattr(master, termios.TCSANOW, terminal)
        # Exercise queued input through the production terminal handoff. The
        # random output marker, rather than a prompt heuristic or guest-shell
        # modification, proves that the interactive shell ran the input.
        payload = ("printf '\\n%s\\n' "
                   f"'{command_marker}'\nexit\n").encode("ascii")
        write_all(master, payload)
        input_delivered = True
        while time.monotonic() < deadline:
            if not pty_eof:
                ready, _, _ = select.select(
                    [master], [], [], min(1.0, deadline - time.monotonic()))
                if ready:
                    try:
                        chunk = os.read(master, 4096)
                    except OSError as error:
                        if error.errno != errno.EIO:
                            raise
                        chunk = b""
                    if chunk:
                        output.extend(chunk)
                        if len(output) > 64 * 1024:
                            raise RuntimeError("interactive profile SSH output exceeded its fixed bound")
                        normalized = re.sub(rb"\r+\n", b"\n", bytes(output))
                        if not command_executed and marker_line(command_marker) in normalized:
                            command_executed = True
                    else:
                        pty_eof = True
            else:
                select.select([], [], [], min(0.1, max(0.0, deadline - time.monotonic())))
            now = time.monotonic()
            if reporter is not None and now >= next_progress:
                reporter.progress(
                    Stage.PROFILE_INTERACTIVE_SSH,
                    elapsed_ms=max(0, round((now - started) * 1000)),
                    phase=("waiting-for-interactive-command" if not command_executed else
                           "waiting-for-session-completion"),
                    bytes_received=len(output))
                next_progress = now + 15
            if not child_reaped:
                waited, raw_status = os.waitpid(pid, os.WNOHANG)
                if waited == pid:
                    child_reaped = True
                    status = raw_status
            if pty_eof and child_reaped:
                break
        if not child_reaped or not pty_eof:
            raise RuntimeError(
                f"public profile SSH interactive qualification exceeded {timeout}s "
                f"(input_delivered={input_delivered}, "
                f"command_executed={command_executed}, completion={pty_eof and child_reaped}): "
                f"{SINGLETON_CI.sanitize_diagnostic_output(output.decode(errors='replace'))[-2000:]}")
        require(status is not None, "public profile SSH child exited without a wait status")
        exit_code = os.waitstatus_to_exitcode(status)
        if exit_code != 0:
            classification = profile_route_failure_classification("ssh")
            raise RuntimeError(
                f"public profile SSH route failed ({classification}): "
                + SINGLETON_CI.sanitize_diagnostic_output(
                    output.decode(errors="replace"))[-2000:])
        require(input_delivered, "interactive command input was not delivered to the local PTY")
        require(command_executed, "interactive guest shell did not execute the sentinel command")
        evidence = {
            "session_established": command_executed,
            "input_delivered": input_delivered,
            "command_executed": command_executed,
            "completed": pty_eof and child_reaped and exit_code == 0,
            "ssh_exit_code": exit_code,
        }
        return evidence
    finally:
        if not child_reaped:
            _terminate_profile_interactive_ssh(pid)
        try:
            os.close(master)
        except OSError:
            pass


def qualify_profile_interactive_ssh(instance, env: dict[str, str], *, reporter=None) -> dict[str, object]:
    """Qualify the public route without modifying guest shell initialization."""
    del instance
    return pty_ssh(env, command_token=uuid.uuid4().hex, reporter=reporter)


def _acceptance_clean_environment(owner_uid: int) -> dict[str, str]:
    owner = pwd.getpwuid(owner_uid)
    return {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": owner.pw_dir,
            "LANG": "C", "LC_ALL": "C", "TERM": "dumb"}


def _acceptance_host_sudo(owner_uid: int, arguments: list[str], *,
                          timeout: int = 15) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["/usr/bin/sudo", "-n", *arguments], stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
        check=False, env=_acceptance_clean_environment(owner_uid))


def _probe_marker_payload(name: str, owner_uid: int, control_gid: int,
                          expected_uid: int) -> bytes:
    if not PROFILE_PROBE_ACCOUNT_RE.fullmatch(name):
        raise RuntimeError("restricted probe account name is outside its fixed namespace")
    record = {"schema_version": 1, "account": name, "owner_uid": owner_uid,
              "control_gid": control_gid, "expected_uid": expected_uid}
    return (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


_PROBE_MARKER_PUBLISHER = r"""
import grp, json, os, re, stat, sys

name, payload_hex, create_directory = sys.argv[1:]
if not re.fullmatch(r"lm-policy-[0-9a-f]{16}", name):
    raise SystemExit("invalid acceptance probe account name")
payload = bytes.fromhex(payload_hex)
record = json.loads(payload.decode("ascii"))
if (len(payload) > 4096 or not isinstance(record, dict)
        or set(record) != {"schema_version", "account", "owner_uid", "control_gid", "expected_uid"}
        or type(record.get("schema_version")) is not int or record.get("schema_version") != 1
        or record.get("account") != name
        or type(record.get("owner_uid")) is not int or record["owner_uid"] <= 0
        or type(record.get("control_gid")) is not int or not 1 <= record["control_gid"] < 1000
        or type(record.get("expected_uid")) is not int or not 100 <= record["expected_uid"] < 1000
        or json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n" != payload):
    raise SystemExit("invalid acceptance probe marker payload")
parent_fd = os.open("/var/lib/little-mester-vm",
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
root_fd = marker_fd = -1
try:
    parent = os.fstat(parent_fd)
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0
            or parent.st_gid != grp.getgrnam("lm-vm").gr_gid
            or stat.S_IMODE(parent.st_mode) != 0o751):
        raise SystemExit("unsafe acceptance probe parent")
    directory = "acceptance-probe-accounts"
    if create_directory == "1":
        try:
            os.mkdir(directory, 0o755, dir_fd=parent_fd)
        except FileExistsError:
            pass
        else:
            os.chmod(directory, 0o755, dir_fd=parent_fd, follow_symlinks=False)
            os.fsync(parent_fd)
    root_fd = os.open(directory,
                      os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                      dir_fd=parent_fd)
    root = os.fstat(root_fd)
    if (not stat.S_ISDIR(root.st_mode) or root.st_uid != 0 or root.st_gid != 0
            or stat.S_IMODE(root.st_mode) != 0o755):
        raise SystemExit("unsafe acceptance probe marker directory")
    filename = name + ".json"
    try:
        os.stat(filename, dir_fd=root_fd, follow_symlinks=False)
    except FileNotFoundError:
        pass
    else:
        raise SystemExit("acceptance probe marker already exists")
    marker_fd = os.open(".", os.O_TMPFILE | os.O_WRONLY | os.O_CLOEXEC,
                        0o600, dir_fd=root_fd)
    os.fchown(marker_fd, 0, 0)
    view = memoryview(payload)
    while view:
        written = os.write(marker_fd, view)
        if written <= 0:
            raise SystemExit("acceptance probe marker write made no progress")
        view = view[written:]
    os.fchmod(marker_fd, 0o444)
    os.fsync(marker_fd)
    os.link(f"/proc/self/fd/{marker_fd}", filename,
            dst_dir_fd=root_fd, follow_symlinks=True)
    os.fsync(root_fd)
    os.fsync(parent_fd)
finally:
    if marker_fd >= 0:
        os.close(marker_fd)
    if root_fd >= 0:
        os.close(root_fd)
    os.close(parent_fd)
"""


def _publish_probe_marker(owner_uid: int, name: str, payload: bytes, *,
                          create_directory: bool = False) -> None:
    parent = os.lstat(PROFILE_PROBE_PARENT)
    try:
        state_group = grp.getgrnam("lm-vm")
    except KeyError as error:
        raise RuntimeError("shared profile state group is unavailable") from error
    if (not stat.S_ISDIR(parent.st_mode) or stat.S_ISLNK(parent.st_mode)
            or parent.st_uid != 0 or parent.st_gid != state_group.gr_gid
            or stat.S_IMODE(parent.st_mode) != 0o751):
        raise RuntimeError("acceptance probe parent has unsafe metadata")
    try:
        info = os.lstat(PROFILE_PROBE_MARKER_ROOT)
    except FileNotFoundError:
        if not create_directory:
            raise RuntimeError("acceptance probe marker directory is missing")
        created = _acceptance_host_sudo(owner_uid, [
            "/usr/bin/install", "-d", "-o", "root", "-g", "root", "-m", "0755",
            str(PROFILE_PROBE_MARKER_ROOT)])
        if created.returncode:
            raise RuntimeError("could not create the root-owned acceptance marker directory")
        info = os.lstat(PROFILE_PROBE_MARKER_ROOT)
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != 0 or info.st_gid != 0
            or stat.S_IMODE(info.st_mode) != 0o755):
        raise RuntimeError("acceptance probe marker directory has unsafe metadata")
    marker = PROFILE_PROBE_MARKER_ROOT / f"{name}.json"
    try:
        marker_info = os.lstat(marker)
    except FileNotFoundError:
        marker_info = None
    if marker_info is not None:
        raise RuntimeError("acceptance probe marker already exists; preserving it")
    # O_TMPFILE plus linkat-style publication avoids exposing a partial marker;
    # the privileged publisher fsyncs the file and both affected directories.
    installed = _acceptance_host_sudo(owner_uid, [
        "/usr/bin/python3", "-I", "-c", _PROBE_MARKER_PUBLISHER,
        name, payload.hex(), "1" if create_directory else "0"])
    if installed.returncode:
        raise RuntimeError("could not atomically and durably publish acceptance probe marker")


def _cleanup_probe_marker(owner_uid: int, marker: pathlib.Path,
                          *, host_sudo=None) -> bool:
    if host_sudo is None:
        host_sudo = lambda arguments: _acceptance_host_sudo(owner_uid, arguments)
    if marker.parent != PROFILE_PROBE_MARKER_ROOT or not PROFILE_PROBE_ACCOUNT_RE.fullmatch(
            marker.stem.removesuffix(".json")):
        raise RuntimeError("acceptance probe marker path is outside its fixed namespace")
    try:
        parent = os.lstat(PROFILE_PROBE_MARKER_ROOT)
    except FileNotFoundError:
        return False
    if (not stat.S_ISDIR(parent.st_mode) or stat.S_ISLNK(parent.st_mode)
            or parent.st_uid != 0 or parent.st_gid != 0
            or stat.S_IMODE(parent.st_mode) != 0o755):
        raise RuntimeError("acceptance probe marker directory has unsafe metadata")
    try:
        info = os.lstat(marker)
    except FileNotFoundError:
        return False
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != 0 or info.st_gid != 0
            or stat.S_IMODE(info.st_mode) != 0o444 or info.st_nlink != 1
            or info.st_size > 4096):
        raise RuntimeError("acceptance probe marker has unsafe metadata")
    raw = marker.read_bytes()
    try:
        record = json.loads(raw.decode("ascii"))
    except (UnicodeError, json.JSONDecodeError) as error:
        raise RuntimeError("acceptance probe marker is malformed") from error
    if (not isinstance(record, dict)
            or set(record) != {"schema_version", "account", "owner_uid", "control_gid",
                               "expected_uid"}
            or type(record.get("schema_version")) is not int
            or record["schema_version"] != 1
            or record.get("account") != marker.name.removesuffix(".json")
            or not PROFILE_PROBE_ACCOUNT_RE.fullmatch(record["account"])
            or type(record.get("owner_uid")) is not int or record["owner_uid"] != owner_uid
            or type(record.get("control_gid")) is not int
            or not 1 <= record["control_gid"] < 1000
            or type(record.get("expected_uid")) is not int
            or not 100 <= record["expected_uid"] < 1000
            or json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii")
            + b"\n" != raw):
        raise RuntimeError("acceptance probe marker identity is malformed")
    account_name = record["account"]
    try:
        account = pwd.getpwnam(account_name)
    except KeyError:
        account = None
    if account is not None:
        try:
            control_group = grp.getgrnam("lm-vm-control")
        except KeyError as error:
            raise RuntimeError("control group disappeared; preserving acceptance account") from error
        if (account.pw_uid != record["expected_uid"]
                or account.pw_uid in (0, owner_uid)
                or account.pw_gid != record["control_gid"]
                or control_group.gr_gid != record["control_gid"]
                or account.pw_shell != "/usr/sbin/nologin"
                or account.pw_dir != "/nonexistent"
                or set(os.getgrouplist(account_name, account.pw_gid)) != {account.pw_gid}):
            raise RuntimeError("acceptance account identity changed; preserving it")
        removed = host_sudo(["/usr/sbin/userdel", account_name])
        if removed.returncode:
            raise RuntimeError("could not remove the exact acceptance probe account")
        try:
            pwd.getpwnam(account_name)
        except KeyError:
            pass
        else:
            raise RuntimeError("acceptance probe account remained after userdel")
    unlinked = host_sudo(["/usr/bin/unlink", "--", str(marker)])
    if unlinked.returncode:
        raise RuntimeError("could not remove the verified acceptance probe marker")
    return True


def cleanup_restricted_authorization_probe_accounts(owner_uid: int) -> int:
    """Remove only system accounts enumerated by exact root-owned local markers."""
    if os.getuid() != owner_uid or owner_uid == 0:
        raise RuntimeError("acceptance fixture cleanup requires the recorded non-root owner")
    try:
        info = os.lstat(PROFILE_PROBE_MARKER_ROOT)
    except FileNotFoundError:
        return 0
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != 0 or info.st_gid != 0
            or stat.S_IMODE(info.st_mode) != 0o755):
        raise RuntimeError("acceptance probe marker directory has unsafe metadata")
    markers = sorted(PROFILE_PROBE_MARKER_ROOT.iterdir(), key=lambda path: path.name)
    removed = 0
    failures = []
    for marker in markers:
        if not marker.name.endswith(".json"):
            failures.append(f"unexpected marker entry: {marker.name}")
            continue
        try:
            if _cleanup_probe_marker(owner_uid, marker):
                removed += 1
        except BaseException as error:  # noqa: BLE001 - preserve other marked fixtures
            failures.append(f"{marker.name}:{type(error).__name__}:{error}")
    if failures:
        raise RuntimeError("acceptance probe cleanup refused: " + "; ".join(failures))
    if not list(PROFILE_PROBE_MARKER_ROOT.iterdir()):
        result = _acceptance_host_sudo(owner_uid, ["/usr/bin/rmdir", "--",
                                                   str(PROFILE_PROBE_MARKER_ROOT)])
        if result.returncode:
            raise RuntimeError("could not remove the empty acceptance probe marker directory")
    return removed


def _remove_empty_probe_marker_directory(owner_uid: int) -> None:
    try:
        info = os.lstat(PROFILE_PROBE_MARKER_ROOT)
    except FileNotFoundError:
        return
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != 0 or info.st_gid != 0
            or stat.S_IMODE(info.st_mode) != 0o755):
        raise RuntimeError("acceptance probe marker directory has unsafe metadata")
    if not list(PROFILE_PROBE_MARKER_ROOT.iterdir()):
        result = _acceptance_host_sudo(owner_uid, ["/usr/bin/rmdir", "--",
                                                   str(PROFILE_PROBE_MARKER_ROOT)])
        if result.returncode:
            raise RuntimeError("could not remove the empty acceptance probe marker directory")


def verify_restricted_interactive_authorization(instance, owner_uid: int) -> None:
    """Exercise the installed sudo policy as a control-group caller, not the owner."""
    clean_env = _acceptance_clean_environment(owner_uid)
    control_gid = grp.getgrnam("lm-vm-control").gr_gid
    caller = "lm-policy-" + uuid.uuid4().hex[:16]
    try:
        pwd.getpwnam(caller)
    except KeyError:
        pass
    else:
        raise RuntimeError("restricted sudo-policy probe account unexpectedly exists")

    expected_policy = PROFILE_INSTALLER.PROFILE_CONTROL_SUDOERS_BYTES
    require(SINGLETON_CI.protected_file_bytes(CONTROL_SUDOERS, limit=4096) == expected_policy,
            "installed interactive sudo policy differs from the signed candidate")
    mapping_path = pathlib.Path("/etc/little-mester-vm/profiles") / instance.name / "profile.json"
    mapping_before = SINGLETON_CI.protected_file_bytes(mapping_path, limit=1024 * 1024)

    def unit_signature() -> dict[str, tuple[str | None, ...]]:
        result = {}
        for unit in (instance.vm_unit, instance.proxy_unit,
                     instance.workspace_unit, instance.metrics_unit):
            state = SINGLETON_CI.service_state(unit, timeout=10)
            result[unit] = tuple(state.get(key) for key in (
                "LoadState", "ActiveState", "SubState", "MainPID", "Result"))
        return result

    units_before = unit_signature()
    require(all(state[0] == "loaded" and state[1] == "inactive" and state[3] == "0"
                for state in units_before.values()),
            "restricted authorization probe requires an installed but stopped profile")

    def host_sudo(arguments: list[str], *, timeout: int = 15) -> subprocess.CompletedProcess:
        return _acceptance_host_sudo(owner_uid, arguments, timeout=timeout)

    def restricted_sudo(arguments: list[str], *, input_data: bytes = b"") -> tuple[int, str]:
        result = subprocess.run(
            ["/usr/bin/sudo", "-n", "-u", caller, "--",
             "/usr/bin/sudo", "-n", *arguments],
            input=input_data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=10, check=False, env=clean_env)
        output = (result.stdout or b"") + (result.stderr or b"")
        require(len(output) <= 8192, "restricted sudo-policy probe output exceeded its bound")
        return result.returncode, output.decode("utf-8", "replace")

    used_uids = {account.pw_uid for account in pwd.getpwall()}
    available_uids = [uid for uid in range(100, 1000) if uid not in used_uids]
    if not available_uids:
        raise RuntimeError("no unused system UID is available for the restricted policy probe")
    probe_uid = available_uids[int.from_bytes(os.urandom(4), "big") % len(available_uids)]
    marker = PROFILE_PROBE_MARKER_ROOT / f"{caller}.json"
    marker_payload = _probe_marker_payload(caller, owner_uid, control_gid, probe_uid)
    _publish_probe_marker(owner_uid, caller, marker_payload, create_directory=True)
    created_uid: int | None = None
    try:
        added = host_sudo([
            "/usr/sbin/useradd", "--system", "--uid", str(probe_uid),
            "--no-create-home", "--no-user-group", "--home-dir", "/nonexistent",
            "--gid", "lm-vm-control", "--shell", "/usr/sbin/nologin", caller,
        ])
        require(added.returncode == 0, "could not create the restricted sudo-policy probe account")
        account = pwd.getpwnam(caller)
        created_uid = account.pw_uid
        require(account.pw_uid not in (0, owner_uid) and account.pw_gid == control_gid
                and set(os.getgrouplist(caller, account.pw_gid)) == {control_gid},
                "restricted sudo-policy probe account has unexpected group privileges")

        def permitted(arguments: tuple[str, ...]) -> None:
            status, _output = restricted_sudo([
                "-l", "-u", "root", "--", str(CONTROL_HELPER), *arguments])
            require(status == 0,
                    f"installed policy did not authorize the intended interactive route: {arguments[1]}")

        def refused_by_policy(arguments: tuple[str, ...], label: str) -> None:
            status, output = restricted_sudo(["--", str(CONTROL_HELPER), *arguments])
            require(status != 0 and "REFUSED:" not in output,
                    f"restricted caller reached the helper through forbidden {label} authorization")

        for operation in ("ssh", "tui"):
            permitted(("interactive", operation, instance.name))
            status, output = restricted_sudo([
                "--", str(CONTROL_HELPER), "interactive", operation, instance.name])
            require(status == 2 and "not from the enrolled owner" in output,
                    f"restricted control-group caller accessed another owner's profile via {operation}")

        for malformed in (
                ("interactive", "ssh", instance.name, "extra"),
                ("interactive", "tui", "..")):
            permitted(malformed)
            status, output = restricted_sudo(["--", str(CONTROL_HELPER), *malformed])
            require(status == 2 and "REFUSED: unsupported fixed interactive profile invocation" in output,
                    "root helper did not reject malformed arguments admitted by the narrow wildcard")

        refused_by_policy(("interactive", "unexpected", instance.name), "unexpected operation")
        refused_by_policy(("service", "workspace-socket-ready", instance.name),
                          "internal service dispatch")
        status, output = restricted_sudo(
            ["--", str(CONTROL_HELPER)],
            input_data=b'{"schema_version":1,"operation":"service"}\n')
        require(status == 2 and "profile control operation is not allowlisted" in output,
                "no-argument owner protocol accepted an internal service operation")

    finally:
        if created_uid is not None:
            require(created_uid == probe_uid,
                    "restricted sudo-policy probe account UID differs from its durable marker")
        _cleanup_probe_marker(owner_uid, marker, host_sudo=host_sudo)
        _remove_empty_probe_marker_directory(owner_uid)

    require(SINGLETON_CI.protected_file_bytes(mapping_path, limit=1024 * 1024) == mapping_before,
            "restricted authorization probe changed the profile mapping")
    require(unit_signature() == units_before,
            "restricted authorization probe changed profile service state")
    print("profile_interactive_sudo_authorization=PASS caller=restricted ssh=true tui=true "
          "malformed=helper-refused unexpected=policy-denied service=policy-denied "
          "protocol-unexpected=helper-refused non-owner=helper-refused "
          "profile-state=unchanged", flush=True)


GNU_TIMEOUT_VERSION_OUTPUT_LIMIT = 4096
def parse_gnu_timeout_version(output: bytes) -> str | None:
    """Use the common bounded GNU identity parser, ignoring incidental banner text."""
    return GNU_TIMEOUT.parse_version(output)


def qualify_profile_noninteractive_guest_exec(instance) -> bytes:
    """Prove ordinary public guest execution and exact stdout, independent of timeout."""
    token = "LM_PROFILE_GUEST_EXECUTED_" + uuid.uuid4().hex
    command = "printf '%s' " + shlex.quote(token)
    result = profile_guest_exec(
        instance, command, phase="profile_guest_noninteractive_exec", timeout=30)
    require(result == token.encode("ascii"),
            "public noninteractive guest exec returned unexpected output")
    print("profile_guest_noninteractive_exec=PASS exact_stdout=true "
          f"output_bytes={len(result)}", flush=True)
    return result


def qualify_profile_subsequent_boot_network_wait(
        instance, *, previous_boot_id: str) -> dict[str, str]:
    """Bind the deferred wait policy and successful invocation to a later boot."""
    require(re.fullmatch(
        r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}",
        previous_boot_id) is not None,
        "previous profile guest boot identity is malformed")
    unit = "systemd-networkd-wait-online.service"
    unit_path = SYSTEM_ACCEPTANCE._expected_systemd_unit_object_path(unit)
    command = (
        "set -eu; "
        "boot_id_before=$(cat /proc/sys/kernel/random/boot_id); "
        f"unit={shlex.quote(unit)}; "
        "invocation_before=$(systemctl show --property=InvocationID --value \"$unit\"); "
        "exec_start_json=$(/usr/bin/busctl --system --json=short get-property "
        "org.freedesktop.systemd1 "
        f"{shlex.quote(unit_path)} "
        "org.freedesktop.systemd1.Service ExecStart); "
        "systemctl show --no-pager "
        "--property=ExecMainStartTimestampMonotonic "
        "--property=ExecMainExitTimestampMonotonic "
        "--property=ExecMainStatus "
        "--property=InvocationID "
        "--property=NeedDaemonReload "
        "--property=Result \"$unit\"; "
        "boot_id_after=$(cat /proc/sys/kernel/random/boot_id); "
        "test \"$boot_id_before\" = \"$boot_id_after\"; "
        "printf 'invocation_before=%s\\n' \"$invocation_before\"; "
        "printf 'ExecStartJson=%s\\n' \"$exec_start_json\"; "
        "printf 'boot_id_before=%s\\n' \"$boot_id_before\"; "
        "printf 'boot_id_after=%s\\n' \"$boot_id_after\"")
    result = profile_guest_exec(
        instance, command, phase="profile_subsequent_boot_network_wait_qualification", timeout=30)
    values = {}
    for line in result.decode("utf-8", errors="strict").splitlines():
        key, separator, value = line.partition("=")
        require(separator and key not in values,
                "guest returned malformed subsequent-boot network wait evidence")
        values[key] = value
    required = {
        "ExecStartJson", "ExecMainStartTimestampMonotonic",
        "ExecMainExitTimestampMonotonic", "ExecMainStatus",
        "InvocationID", "NeedDaemonReload", "Result", "invocation_before",
        "boot_id_before", "boot_id_after",
    }
    require(set(values) == required,
            "guest omitted subsequent-boot network wait invocation evidence")
    invocation_times = _parse_profile_network_wait_exec_start_json(values["ExecStartJson"])
    require(invocation_times is not None,
            "subsequent boot did not execute exactly one successful routable-only wait command")
    start_monotonic, exit_monotonic = invocation_times
    started = values["ExecMainStartTimestampMonotonic"]
    finished = values["ExecMainExitTimestampMonotonic"]
    require(started.isdecimal() and int(started) == start_monotonic
            and finished.isdecimal() and int(finished) == exit_monotonic
            and values["ExecMainStatus"] == "0" and values["Result"] == "success",
            "subsequent-boot wait invocation timestamps or main-process status disagree")
    require(re.fullmatch(r"[a-f0-9]{32}", values["InvocationID"]) is not None
            and values["InvocationID"] != "0" * 32
            and values["InvocationID"] == values["invocation_before"]
            and values["NeedDaemonReload"] == "no",
            "network wait configuration is stale or invocation changed during the probe")
    boot_pattern = (r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-"
                    r"[a-f0-9]{4}-[a-f0-9]{12}")
    require(re.fullmatch(boot_pattern, values["boot_id_before"]) is not None
            and values["boot_id_before"] == values["boot_id_after"]
            and values["boot_id_before"] != previous_boot_id,
            "network wait evidence is not from a new guest boot")
    elapsed_ms = (int(finished) - int(started)) // 1000
    print("profile_subsequent_boot_network_wait=PASS "
          "effective_policy=true successful_same_invocation=true "
          f"elapsed_ms={elapsed_ms}", flush=True)
    return values


def _parse_profile_network_wait_exec_start_json(value: str) -> tuple[int, int] | None:
    """Parse one typed systemd ExecStart record and preserve argv boundaries."""
    try:
        if not isinstance(value, str) or len(value) > 8192:
            raise ValueError
        if len(value.encode("utf-8", "strict")) > 8192:
            raise ValueError

        def unique_object(pairs):
            result = {}
            for key, item in pairs:
                if key in result:
                    raise ValueError
                result[key] = item
            return result

        def reject_constant(_value):
            raise ValueError

        document = json.loads(value, object_pairs_hook=unique_object,
                              parse_constant=reject_constant)
        if (not isinstance(document, dict) or set(document) != {"type", "data"}
                or document["type"] != "a(sasbttttuii)"
                or not isinstance(document["data"], list)
                or len(document["data"]) != 1):
            raise ValueError
        record = document["data"][0]
        if not isinstance(record, list) or len(record) != 10:
            raise ValueError
        (path, argv, ignore_errors, _start_realtime, start_monotonic,
         _exit_realtime, exit_monotonic, pid, code, status) = record
        if (path != "/lib/systemd/systemd-networkd-wait-online"
                or argv != [path, "--any", "-o", "routable"]
                or type(ignore_errors) is not bool or ignore_errors
                or any(type(item) is not int for item in (
                    _start_realtime, start_monotonic, _exit_realtime,
                    exit_monotonic, pid, code, status))
                or any(not 0 <= item < 2**64 for item in (
                    _start_realtime, start_monotonic, _exit_realtime, exit_monotonic))
                or not 0 < pid < 2**32
                or not -(2**31) <= code < 2**31 or not -(2**31) <= status < 2**31
                or code != 1 or status != 0
                or start_monotonic <= 0 or exit_monotonic < start_monotonic):
            raise ValueError
        return start_monotonic, exit_monotonic
    except (ValueError, UnicodeError, TypeError, json.JSONDecodeError, RecursionError):
        return None


def _profile_guest_timeout_identity_output(instance) -> bytes:
    command = (
        "set -eu; printf 'resolved_path='; readlink -f -- /usr/bin/timeout; "
        "printf 'package_owner='; dpkg-query -S /usr/bin/gnutimeout; "
        "printf 'package_version='; dpkg-query -W -f='${Version}' gnu-coreutils; "
        "printf '\\nversion_output_begin\\n'; LC_ALL=C /usr/bin/timeout --version")
    return profile_guest_exec(
        instance, command, phase="profile_guest_timeout_tool_qualification", timeout=30)


def _parse_profile_guest_timeout_identity(output: bytes) -> dict[str, str] | None:
    if not isinstance(output, bytes) or len(output) > GNU_TIMEOUT.VERSION_OUTPUT_LIMIT:
        return None
    prefix, separator, version_output = output.partition(b"version_output_begin\n")
    if not separator:
        return None
    lines = prefix.splitlines()
    if len(lines) != 3:
        return None
    resolved = lines[0].partition(b"=")
    owner = lines[1].partition(b"=")
    package_version = lines[2].partition(b"=")
    if (not resolved[1] or not owner[1] or not package_version[1]
            or resolved[0] != b"resolved_path"
            or owner[0] != b"package_owner"
            or package_version[0] != b"package_version"
            or resolved[2] != b"/usr/bin/gnutimeout"
            or owner[2] != b"gnu-coreutils: /usr/bin/gnutimeout"
            or not GNU_TIMEOUT.valid_package_version(package_version[2])):
        return None
    version = GNU_TIMEOUT.parse_version(version_output)
    if version is None:
        return None
    return {"path": "/usr/bin/timeout", "resolved_path": "/usr/bin/gnutimeout",
            "package": "gnu-coreutils",
            "package_version": package_version[2].decode("ascii"), "version": version}


PROFILE_TIMEOUT_FIXTURE_SOURCE = REPO / "tests/fixtures/profile-ssh-guest-command.py"
PROFILE_TIMEOUT_FIXTURE_GUEST_DIRECTORY = pathlib.PurePosixPath("/workspace")


def _stage_profile_timeout_guest_fixture(instance, token: str) -> tuple[pathlib.Path, str, tuple[int, int], bytes]:
    """Stage the checked-in static timeout fixture through the shared workspace."""
    if re.fullmatch(r"[a-f0-9]{32}", token) is None:
        raise RuntimeError("profile timeout fixture token is invalid")
    workspace = pathlib.Path(instance.workspace_path)
    try:
        workspace_info = os.lstat(workspace)
    except OSError as error:
        raise RuntimeError("profile timeout fixture workspace is unavailable") from error
    if (not stat.S_ISDIR(workspace_info.st_mode) or stat.S_ISLNK(workspace_info.st_mode)
            or workspace_info.st_uid != os.getuid()):
        raise RuntimeError("profile timeout fixture workspace has unsafe identity")
    try:
        source_info = os.lstat(PROFILE_TIMEOUT_FIXTURE_SOURCE)
        if (not stat.S_ISREG(source_info.st_mode) or stat.S_ISLNK(source_info.st_mode)
                or source_info.st_nlink != 1 or source_info.st_uid not in (0, os.getuid())
                or source_info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
                or source_info.st_size > 64 * 1024):
            raise RuntimeError("checked-in profile timeout fixture is not protected")
        source = PROFILE_TIMEOUT_FIXTURE_SOURCE.read_bytes()
    except OSError as error:
        raise RuntimeError("checked-in profile timeout fixture is unavailable") from error
    if len(source) != source_info.st_size:
        raise RuntimeError("checked-in profile timeout fixture changed while reading")
    fixture = workspace / f".lm-profile-timeout-fixture-{token}.py"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        descriptor = os.open(fixture, flags, 0o500)
    except OSError as error:
        raise RuntimeError("profile timeout fixture staging path is unavailable") from error
    try:
        os.fchmod(descriptor, 0o500)
        opened = os.fstat(descriptor)
        if (not stat.S_ISREG(opened.st_mode) or opened.st_uid != os.getuid()
                or stat.S_IMODE(opened.st_mode) != 0o500 or opened.st_nlink != 1):
            raise RuntimeError("profile timeout fixture staging metadata is unsafe")
        view = memoryview(source)
        while view:
            count = os.write(descriptor, view)
            if count <= 0:
                raise OSError("profile timeout fixture staging made no progress")
            view = view[count:]
        os.fsync(descriptor)
        identity = (opened.st_dev, opened.st_ino)
    finally:
        os.close(descriptor)
    digest = hashlib.sha256(source).digest()
    guest_path = str(PROFILE_TIMEOUT_FIXTURE_GUEST_DIRECTORY / fixture.name)
    return fixture, guest_path, identity, digest


def _remove_staged_profile_timeout_fixture(path: pathlib.Path,
                                           expected_identity: tuple[int, int],
                                           expected_digest: bytes) -> None:
    try:
        before = os.lstat(path)
    except FileNotFoundError:
        return
    if (not stat.S_ISREG(before.st_mode) or stat.S_ISLNK(before.st_mode)
            or (before.st_dev, before.st_ino) != expected_identity
            or before.st_uid != os.getuid() or stat.S_IMODE(before.st_mode) != 0o500
            or before.st_nlink != 1 or before.st_size > 64 * 1024):
        raise RuntimeError("profile timeout fixture staging identity changed; preserving it")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        opened = os.fstat(descriptor)
        if ((opened.st_dev, opened.st_ino) != expected_identity
                or not stat.S_ISREG(opened.st_mode) or opened.st_uid != os.getuid()
                or stat.S_IMODE(opened.st_mode) != 0o500 or opened.st_nlink != 1
                or opened.st_size != before.st_size):
            raise RuntimeError("profile timeout fixture changed while opening; preserving it")
        content = bytearray()
        while len(content) <= 64 * 1024:
            block = os.read(descriptor, min(4096, 64 * 1024 + 1 - len(content)))
            if not block:
                break
            content.extend(block)
    finally:
        os.close(descriptor)
    if hashlib.sha256(content).digest() != expected_digest:
        raise RuntimeError("profile timeout fixture contents changed; preserving it")
    os.unlink(path)


def _profile_timeout_guest_fixture_command(fixture_path: str, marker: str) -> str:
    return shlex.join(GNU_TIMEOUT.behavior_fixture_argv(
        fixture_path, "timeout-parent-exits", marker))


def _profile_timeout_guest_inspection_command(fixture_path: str, marker: str) -> str:
    return shlex.join(GNU_TIMEOUT.behavior_fixture_argv(
        fixture_path, "inspect-timeout", marker))


def _profile_ssh_staging_directories() -> tuple[str, ...]:
    runtime = pathlib.Path(f"/run/user/{os.getuid()}")
    try:
        info = os.lstat(runtime)
    except OSError as error:
        raise RuntimeError("private owner runtime is unavailable for timeout credential check") from error
    require(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode)
            and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
            "private owner runtime is unsafe for timeout credential check")
    return tuple(sorted(path.name for path in runtime.iterdir()
                        if path.name.startswith("lm-system-ssh-")))


PROFILE_TIMEOUT_INSPECTION_FIELDS = frozenset({
    "records", "before", "after", "cleanup_signals", "record_errors", "anchors_removed",
})
PROFILE_TIMEOUT_RECORD_FIELDS = frozenset({"pid", "ppid", "pgid", "sid", "starttime"})
PROFILE_TIMEOUT_PROCESS_VIEW_FIELDS = frozenset({
    "pid", "ppid", "state", "pgid", "sid", "starttime",
})
PROFILE_TIMEOUT_PID_LIMIT = (1 << 31) - 1
PROFILE_TIMEOUT_STARTTIME_LIMIT = (1 << 63) - 1


def _profile_timeout_inspection_evidence_valid(evidence: object) -> bool:
    """Require the complete, bounded JSON schema emitted by the fixed guest inspector."""
    if (type(evidence) is not dict
            or set(evidence) != PROFILE_TIMEOUT_INSPECTION_FIELDS):
        return False
    records = evidence["records"]
    if (type(records) is not list or len(records) != 2
            or any(type(record) is not dict
                   or set(record) != PROFILE_TIMEOUT_RECORD_FIELDS
                   for record in records)):
        return False

    def valid_positive_integer(value: object, limit: int) -> bool:
        return type(value) is int and 0 < value <= limit

    def valid_record(record: dict[str, object]) -> bool:
        return (all(valid_positive_integer(record[key], PROFILE_TIMEOUT_PID_LIMIT)
                    for key in ("pid", "ppid", "pgid", "sid"))
                and valid_positive_integer(record["starttime"],
                                           PROFILE_TIMEOUT_STARTTIME_LIMIT))

    if not all(valid_record(record) for record in records):
        return False

    for view_name in ("before", "after"):
        views = evidence[view_name]
        if type(views) is not list or len(views) != 2:
            return False
        for view, record in zip(views, records):
            if view is None:
                continue
            if (type(view) is not dict
                    or set(view) != PROFILE_TIMEOUT_PROCESS_VIEW_FIELDS
                    or type(view["state"]) is not str
                    or re.fullmatch(r"[A-Za-z]", view["state"]) is None
                    or not all(valid_positive_integer(view[key], PROFILE_TIMEOUT_PID_LIMIT)
                               for key in ("pid", "ppid", "pgid", "sid"))
                    or not valid_positive_integer(
                        view["starttime"], PROFILE_TIMEOUT_STARTTIME_LIMIT)
                    or view["pid"] != record["pid"]):
                return False

    return (type(evidence["cleanup_signals"]) is list
            and not evidence["cleanup_signals"]
            and type(evidence["record_errors"]) is list
            and not evidence["record_errors"]
            and type(evidence["anchors_removed"]) is bool)


def qualify_profile_guest_timeout(instance) -> None:
    """Qualify the public managed-guest timeout route and its GNU process-group behavior."""
    identity_output = _profile_guest_timeout_identity_output(instance)
    identity = _parse_profile_guest_timeout_identity(identity_output)
    if identity is None:
        print("profile_guest_timeout_identity=FAIL output_bytes="
              f"{len(identity_output)} output=omitted", file=sys.stderr, flush=True)
        raise RuntimeError(
            "managed guest timeout identity does not match the provisioned GNU coreutils contract")
    print("profile_guest_timeout_identity=PASS "
          f"path={identity['path']} resolved={identity['resolved_path']} "
          f"package={identity['package']} package_version={identity['package_version']} "
          f"version={identity['version']}", flush=True)

    before_directories = _profile_ssh_staging_directories()
    require(not before_directories,
            "SSH credential staging directory remained before timeout behavior qualification")
    token = uuid.uuid4().hex
    staged_fixture, guest_fixture, fixture_identity, fixture_digest = (
        _stage_profile_timeout_guest_fixture(instance, token))
    marker = f"/workspace/.lm-profile-timeout-{token}"
    timeout_command = _profile_timeout_guest_fixture_command(guest_fixture, marker)
    inspection_command = _profile_timeout_guest_inspection_command(guest_fixture, marker)
    started = time.monotonic()
    timeout_output = None
    timeout_error: BaseException | None = None
    timeout_elapsed_ms = 0
    inspection_output = None
    inspection_error: BaseException | None = None
    credential_error: BaseException | None = None
    fixture_error: BaseException | None = None
    try:
        try:
            timeout_output = profile_guest_exec(
                instance, timeout_command, phase="profile_guest_timeout_behavior", timeout=1)
        except Exception as error:  # inspect anchors before classifying route failure
            timeout_error = error
        timeout_elapsed_ms = max(0, round((time.monotonic() - started) * 1000))
        try:
            inspection_output = profile_guest_exec(
                instance, inspection_command,
                phase="profile_guest_timeout_behavior_inspection", timeout=20)
        except Exception as error:  # anchors remain staged if inspection cannot finish
            inspection_error = error
    finally:
        # This check is deliberately independent of the remote inspection result:
        # failure to inspect guest PIDs must not skip local credential cleanup.
        try:
            after_directories = _profile_ssh_staging_directories()
            if after_directories:
                credential_error = RuntimeError(
                    "SSH credential staging directory remained after timeout qualification")
        except Exception as error:
            credential_error = error
        try:
            _remove_staged_profile_timeout_fixture(
                staged_fixture, fixture_identity, fixture_digest)
        except Exception as error:
            fixture_error = error

    failures: list[str] = []
    if timeout_error is None:
        if timeout_output is None:
            failures.append("public managed guest timeout route returned no output")
        else:
            failures.append("public managed guest timeout route returned before its deadline")
    elif isinstance(timeout_error, ProfileGuestExecError):
        if timeout_error.local_transport_deadline:
            failures.append("local guest-exec transport deadline expired")
        if timeout_error.route_status != 255:
            failures.append(
                f"public guest timeout route returned unexpected status={timeout_error.route_status}")
        if timeout_error.stdout != GNU_TIMEOUT.FIXTURE_READY_LINE:
            failures.append("remote timeout route did not preserve its fixture readiness line")
    else:
        failures.append(f"public guest timeout route failed ({type(timeout_error).__name__})")
    if not 800 <= timeout_elapsed_ms < 10000:
        failures.append("public managed guest timeout did not complete within its remote-only window")
    if inspection_error is not None:
        failures.append(f"remote timeout identity inspection failed ({type(inspection_error).__name__})")
    evidence = None
    if (not isinstance(inspection_output, bytes)
            or len(inspection_output) > PROFILE_GUEST_EXEC_OUTPUT_LIMIT):
        failures.append("managed guest timeout process evidence is malformed or incomplete")
    else:
        try:
            evidence = json.loads(inspection_output)
        except (TypeError, ValueError, UnicodeDecodeError, RecursionError):
            evidence = None
        if not _profile_timeout_inspection_evidence_valid(evidence):
            evidence = None
            failures.append("managed guest timeout process evidence is malformed or incomplete")

    if evidence is not None:
        records = evidence.get("records") if type(evidence) is dict else None
        before = evidence.get("before") if type(evidence) is dict else None
        after = evidence.get("after") if type(evidence) is dict else None
        required_fields = {"pid", "ppid", "pgid", "sid", "starttime"}
        valid_records = (
            isinstance(records, list) and len(records) == 2
            and all(type(item) is dict and set(item) == required_fields
                    and all(type(item.get(key)) is int and item[key] > 0
                            for key in required_fields) for item in records))
        if not valid_records:
            failures.append("managed guest timeout omitted valid bounded process identities")
        else:
            parent, descendant = records
            if (parent["pgid"] != parent["ppid"]
                    or descendant["ppid"] != parent["pid"]
                    or descendant["pgid"] != parent["pgid"]
                    or descendant["sid"] != parent["sid"]):
                failures.append("managed guest timeout fixture did not share the command process group")

            def same_identity_alive(record, view) -> bool:
                return (type(view) is dict and view.get("pid") == record["pid"]
                        and view.get("starttime") == record["starttime"]
                        and view.get("pgid") == record["pgid"]
                        and view.get("sid") == record["sid"]
                        and view.get("state") != "Z")

            def valid_process_views(views) -> bool:
                view_fields = {"pid", "ppid", "state", "pgid", "sid", "starttime"}
                return (isinstance(views, list) and len(views) == 2
                        and all(view is None or (
                            type(view) is dict and set(view) == view_fields
                            and type(view.get("state")) is str
                            and re.fullmatch(r"[A-Za-z]", view["state"]) is not None
                            and all(type(view.get(key)) is int and view[key] > 0
                                    for key in view_fields - {"state"})
                            and view["pid"] == record["pid"])
                                for view, record in zip(views, records)))

            if not valid_process_views(before) or not valid_process_views(after):
                failures.append("managed guest timeout inspection omitted current process views")
            else:
                if any(same_identity_alive(record, view)
                       for record, view in zip(records, before)):
                    failures.append("GNU timeout left a recorded command-group process alive")
                if any(same_identity_alive(record, view)
                       for record, view in zip(records, after)):
                    failures.append("bounded identity-checked cleanup left a recorded process alive")
            if evidence.get("record_errors") != []:
                failures.append("managed guest timeout recovery anchors were invalid or not inspectable")
            if evidence.get("cleanup_signals") != []:
                failures.append("GNU timeout required identity-checked recovery cleanup")
            if evidence.get("anchors_removed") is not True:
                failures.append("managed guest timeout recovery anchors were not safely retired")
    if credential_error is not None:
        failures.append(f"SSH credential cleanup assertion failed ({type(credential_error).__name__})")
    if fixture_error is not None:
        failures.append(f"timeout fixture cleanup failed ({type(fixture_error).__name__})")
    if failures:
        details = "; ".join(failures)
        cause = (inspection_error or timeout_error or credential_error or fixture_error)
        if cause is not None:
            raise RuntimeError("managed guest timeout qualification failed: " + details) from cause
        raise RuntimeError("managed guest timeout qualification failed: " + details)
    print("profile_guest_timeout_behavior=PASS timeout_source=remote-gnu-timeout "
          f"route_status=255 local_transport_deadline=false elapsed_ms={timeout_elapsed_ms} "
          "same_pgid=true descendants_dead=true recovery_cleanup=false "
          "identity_checked=true ssh_credentials=clean", flush=True)


PROFILE_GUEST_EXEC_COMMAND_LIMIT = 3500
PROFILE_GUEST_EXEC_OUTPUT_LIMIT = 1024 * 1024
PROFILE_GUEST_EXEC_TIMEOUT_LIMIT = 300
PROFILE_CONTROL_RECOVERY_MARKER_PURPOSE = "recovery"


def _terminate_profile_interactive_ssh(pid: int) -> int | None:
    """Terminate the interactive SSH PTY process group and reap its leader."""
    try:
        os.killpg(pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    deadline = time.monotonic() + 1.0
    while time.monotonic() < deadline:
        try:
            status = os.waitid(
                os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        except ChildProcessError:
            # Without the unreaped direct child as an identity anchor, the
            # process-group number may already have been reused.
            return None
        if status is not None and status.si_pid == pid:
            break
        time.sleep(0.05)
    # Keep the direct child unreaped through the group KILL so its PID/PGID
    # cannot be recycled while ordinary same-group descendants are cleaned up.
    try:
        os.killpg(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    reap_deadline = time.monotonic() + 1.0
    while time.monotonic() < reap_deadline:
        try:
            waited, status = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            return None
        if waited == pid:
            return status
        time.sleep(0.02)
    return None


def _public_profile_guest_exec(instance, command: str, *, timeout: int) -> bytes:
    """Run bounded guest shell code through the public noninteractive exec route."""
    if not isinstance(command, str):
        raise RuntimeError("profile guest command must be text")
    try:
        command_bytes = command.encode("utf-8", errors="strict")
    except UnicodeError as error:
        raise RuntimeError("profile guest command is not valid UTF-8") from error
    if (not command_bytes or len(command_bytes) > PROFILE_GUEST_EXEC_COMMAND_LIMIT
            or any((ord(character) < 0x20 and character not in "\n\t")
                   or ord(character) == 0x7f for character in command)):
        raise RuntimeError("profile guest command is outside its bounded exec form")
    if (type(timeout) is not int
            or not 1 <= timeout <= PROFILE_GUEST_EXEC_TIMEOUT_LIMIT):
        raise RuntimeError("profile guest exec timeout is outside its fixed 1..300 second bound")
    if (type(instance.owner_uid) is not int or os.getuid() != instance.owner_uid
            or os.geteuid() != instance.owner_uid):
        raise RuntimeError("public profile exec must run in the enrolled owner context")
    name = instance.name
    if not isinstance(name, str) or re.fullmatch(r"[a-z][a-z0-9-]{0,31}", name) is None:
        raise RuntimeError("profile selector is outside its bounded public CLI form")

    env = {
        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": pwd.getpwuid(instance.owner_uid).pw_dir,
        "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
    }
    argv = [str(REPO / "lab"), "vm", "profile", "exec", name,
            "--timeout", str(timeout), "--", "/bin/bash", "-lc", command]
    try:
        result = STAGE_REPORTING.run_process(
            argv, timeout=timeout + 10, capture=True, stream=False,
            output_limit=PROFILE_GUEST_EXEC_OUTPUT_LIMIT,
            kill_on_output_limit=True,
            env=env, operation="profile-guest-exec")
    except subprocess.TimeoutExpired as error:
        def output_bytes(value: object) -> bytes:
            if isinstance(value, bytes):
                return value[:PROFILE_GUEST_EXEC_OUTPUT_LIMIT]
            if isinstance(value, str):
                return value.encode("utf-8", errors="replace")[:PROFILE_GUEST_EXEC_OUTPUT_LIMIT]
            return b""

        raise ProfileGuestExecError(
            f"public profile exec route exceeded its bounded {timeout + 10}s local deadline",
            route_status=None, stdout=output_bytes(error.stdout),
            stderr=output_bytes(error.stderr), local_transport_deadline=True) from error
    if getattr(result, "output_truncated", False):
        raise RuntimeError("public profile guest exec output exceeded its fixed bound")
    if result.returncode:
        if result.returncode == 124:
            reason = f"guest command timed out or returned 124 after its {timeout}s bound"
        else:
            reason = f"guest command failed ({result.returncode})"
        stdout = result.stdout if isinstance(result.stdout, bytes) else b""
        stderr = result.stderr if isinstance(result.stderr, bytes) else b""
        detail = SINGLETON_CI.sanitize_diagnostic_output(
            (stdout + stderr).decode(
                "utf-8", errors="replace"))[-1200:]
        local_transport_deadline = (
            result.returncode == 124
            and re.search(rb"guest command timed out after [0-9]+ seconds", stderr) is not None)
        raise ProfileGuestExecError(
            f"public profile {reason}: {detail}", route_status=result.returncode,
            stdout=stdout, stderr=stderr,
            local_transport_deadline=local_transport_deadline)
    return result.stdout or b""


def profile_guest_exec(instance, command: str, *, phase: str,
                       timeout: int = 45) -> bytes:
    """Run bounded guest code through the authorized noninteractive profile route."""
    global PROFILE_QUALIFICATION_PHASE
    if not isinstance(phase, str) or re.fullmatch(r"[a-z0-9_]{1,96}", phase) is None:
        raise RuntimeError("profile guest exec phase label is invalid")
    PROFILE_QUALIFICATION_PHASE = phase
    return _public_profile_guest_exec(instance, command, timeout=timeout)


def profile_mcp_bundle_fingerprint(sha: str) -> str:
    """Fingerprint native MCP implementation/settings inputs at one exact commit."""
    if SHA_RE.fullmatch(sha) is None:
        raise RuntimeError("MCP bundle fingerprint requires a full commit SHA")
    digest = hashlib.sha256()
    for relative in PROFILE_MCP_UPDATE_BUNDLE_PATHS:
        try:
            result = subprocess.run(
                ["/usr/bin/git", "-C", str(REPO), "rev-parse", "--verify",
                 f"{sha}:{relative}"],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, text=True, timeout=10, check=False,
                env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent",
                     "LANG": "C", "LC_ALL": "C",
                     "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
                     "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1"})
        except (OSError, subprocess.SubprocessError) as error:
            raise RuntimeError("fixed MCP update source could not be inspected") from error
        blob = result.stdout.strip()
        if result.returncode != 0 or re.fullmatch(r"[0-9a-f]{40}", blob) is None:
            raise RuntimeError("fixed MCP update source is missing a protected MCP input")
        digest.update(relative.encode("ascii") + b"\0" + blob.encode("ascii") + b"\0")
    return digest.hexdigest()


def profile_development_fixture_files(guest_root: str) -> dict[str, bytes]:
    """Return a tiny dependency-free npm project rooted in the assigned guest workspace."""
    if (not isinstance(guest_root, str)
            or re.fullmatch(r"/workspace/\.lm-profile-dev-[a-f0-9]{32}", guest_root) is None):
        raise RuntimeError("profile development fixture path is outside its fixed workspace form")
    package = {
        "name": "little-mester-profile-development-smoke",
        "private": True,
        "type": "module",
        "scripts": {"test": "node --test test/*.test.mjs"},
    }
    test_source = (
        "import assert from 'node:assert/strict';\n"
        "import test from 'node:test';\n"
        "import { assignment } from '../src/assigned-workspace.mjs';\n"
        "test('runs Node tests from the assigned named-profile workspace', () => {\n"
        f"  assert.equal(process.cwd(), {json.dumps(guest_root)});\n"
        "  assert.equal(assignment, 'assigned-workspace');\n"
        "});\n"
    )
    return {
        "package.json": (json.dumps(package, sort_keys=True, separators=(",", ":"))
                         + "\n").encode("utf-8"),
        "src/assigned-workspace.mjs": b"export const assignment = 'assigned-workspace';\n",
        "test/assigned-workspace.test.mjs": test_source.encode("utf-8"),
    }


def create_profile_development_fixture(
        workspace: pathlib.Path, owner_uid: int
        ) -> tuple[pathlib.Path, dict[str, bytes], dict[str, tuple[int, int]]]:
    """Create only the exact temporary npm project under this lane's private workspace."""
    filename = ".lm-profile-dev-" + uuid.uuid4().hex
    root = workspace / filename
    files = profile_development_fixture_files("/workspace/" + filename)
    workspace_info = os.lstat(workspace)
    if not stat.S_ISDIR(workspace_info.st_mode) or stat.S_ISLNK(workspace_info.st_mode):
        raise RuntimeError("preserving changed assigned development workspace")
    os.mkdir(root, 0o700)
    os.chmod(root, 0o700, follow_symlinks=False)
    owner_gid = pwd.getpwuid(owner_uid).pw_gid
    root_info = os.lstat(root)
    created_directories: dict[str, tuple[int, int]] = {
        ".": (root_info.st_dev, root_info.st_ino)}
    created_files: dict[str, tuple[int, int]] = {}
    written_lengths: dict[str, int] = {}
    try:
        for relative, payload in files.items():
            path = root / relative
            if path.parent != root:
                directory_key = path.parent.name
                if directory_key not in created_directories:
                    os.mkdir(path.parent, 0o700)
                    os.chmod(path.parent, 0o700, follow_symlinks=False)
                    info = os.lstat(path.parent)
                    created_directories[directory_key] = (info.st_dev, info.st_ino)
            fd = os.open(
                path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                0o600)
            created_info = os.fstat(fd)
            created_files[relative] = (created_info.st_dev, created_info.st_ino)
            written_lengths[relative] = 0
            try:
                os.fchmod(fd, 0o600)
                os.fchown(fd, owner_uid, owner_gid)
                written = 0
                while written < len(payload):
                    count = os.write(fd, payload[written:])
                    if count <= 0:
                        raise OSError("profile development fixture write made no progress")
                    written += count
                    written_lengths[relative] = written
                os.fsync(fd)
            finally:
                os.close(fd)
        identities = {
            "workspace": (workspace_info.st_dev, workspace_info.st_ino),
            **{f"dir:{key}": identity for key, identity in created_directories.items()},
            **{f"file:{key}": identity for key, identity in created_files.items()},
        }
        workspace_after = os.lstat(workspace)
        if ((workspace_after.st_dev, workspace_after.st_ino)
                != identities["workspace"]
                or not stat.S_ISDIR(workspace_after.st_mode)
                or stat.S_ISLNK(workspace_after.st_mode)):
            raise RuntimeError("preserving changed assigned development workspace")
        return root, files, identities
    except BaseException:
        for relative, identity in created_files.items():
            path = root / relative
            try:
                info = os.lstat(path)
                if (stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
                        and (info.st_dev, info.st_ino) == identity
                        and info.st_uid == owner_uid and info.st_gid == owner_gid
                        and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
                        and info.st_size == written_lengths[relative]
                        and path.read_bytes() == files[relative][:written_lengths[relative]]):
                    path.unlink()
            except OSError:
                pass
        for key, identity in reversed(tuple(created_directories.items())):
            directory = root if key == "." else root / key
            try:
                info = os.lstat(directory)
                if (stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode)
                        and (info.st_dev, info.st_ino) == identity
                        and info.st_uid == owner_uid and info.st_gid == owner_gid
                        and stat.S_IMODE(info.st_mode) == 0o700):
                    directory.rmdir()
            except OSError:
                pass
        raise


def cleanup_profile_development_fixture(
        workspace: pathlib.Path, fixture: pathlib.Path, owner_uid: int,
        files: dict[str, bytes], identities: dict[str, tuple[int, int]]) -> None:
    """Stage the guest fixture, then remove only exact inodes via held dirfds."""
    if fixture.parent != workspace or re.fullmatch(r"\.lm-profile-dev-[a-f0-9]{32}",
                                                   fixture.name) is None:
        raise RuntimeError("preserving development fixture outside its exact workspace path")
    workspace_identity = identities.get("workspace")
    root_identity = identities.get("dir:.")
    if workspace_identity is None or root_identity is None:
        raise RuntimeError("preserving development fixture without its parent identity")
    workspace_fd = os.open(
        workspace, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    workspace_info = os.fstat(workspace_fd)
    if ((workspace_info.st_dev, workspace_info.st_ino) != workspace_identity
            or not stat.S_ISDIR(workspace_info.st_mode)):
        os.close(workspace_fd)
        raise RuntimeError("preserving changed assigned development workspace")
    try:
        root_info = os.stat(fixture.name, dir_fd=workspace_fd, follow_symlinks=False)
    except BaseException:
        os.close(workspace_fd)
        raise
    if ((root_info.st_dev, root_info.st_ino) != root_identity
            or not stat.S_ISDIR(root_info.st_mode)):
        os.close(workspace_fd)
        raise RuntimeError("preserving changed profile development fixture directory")

    staging_parent_fd = None
    staging_name = None
    staging_fd = None
    staging_identity = None
    for parent in dict.fromkeys((pathlib.Path(tempfile.gettempdir()), workspace.parent)):
        base_fd = None
        candidate_fd = None
        candidate_name = None
        try:
            base_fd = os.open(
                parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            candidate = pathlib.Path(tempfile.mkdtemp(
                prefix=".lm-profile-dev-cleanup-", dir=parent))
            candidate_name = candidate.name
            candidate_info = os.stat(candidate_name, dir_fd=base_fd, follow_symlinks=False)
            candidate_fd = os.open(
                candidate_name,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=base_fd)
            opened = os.fstat(candidate_fd)
            if ((opened.st_dev, opened.st_ino) != (candidate_info.st_dev, candidate_info.st_ino)
                    or not stat.S_ISDIR(opened.st_mode)):
                continue
            os.fchmod(candidate_fd, 0o700)
            opened = os.fstat(candidate_fd)
            if opened.st_dev == root_info.st_dev:
                staging_parent_fd = base_fd
                staging_name = candidate_name
                staging_fd = candidate_fd
                staging_identity = (opened.st_dev, opened.st_ino)
                base_fd = candidate_fd = None
                break
            current = os.stat(candidate_name, dir_fd=base_fd, follow_symlinks=False)
            if (current.st_dev, current.st_ino) == (opened.st_dev, opened.st_ino):
                os.rmdir(candidate_name, dir_fd=base_fd)
        except OSError:
            pass
        finally:
            if candidate_fd is not None:
                os.close(candidate_fd)
            if base_fd is not None:
                os.close(base_fd)
    if (staging_parent_fd is None or staging_name is None or staging_fd is None
            or staging_identity is None):
        os.close(workspace_fd)
        raise RuntimeError(
            "preserving development fixture without a same-filesystem private staging path")

    try:
        _rename_profile_fixture_noreplace(
            workspace_fd, fixture.name, workspace_identity,
            staging_fd, fixture.name, staging_identity)
        staged_info = os.stat(fixture.name, dir_fd=staging_fd, follow_symlinks=False)
        if (staged_info.st_dev, staged_info.st_ino) != root_identity:
            try:
                os.stat(fixture.name, dir_fd=workspace_fd, follow_symlinks=False)
            except FileNotFoundError:
                _rename_profile_fixture_noreplace(
                    staging_fd, fixture.name, staging_identity,
                    workspace_fd, fixture.name, workspace_identity)
            raise RuntimeError("preserving changed profile development fixture directory")
        _remove_staged_profile_development_fixture(
            staging_fd, fixture.name, owner_uid, files, identities)
        current_staging = os.stat(
            staging_name, dir_fd=staging_parent_fd, follow_symlinks=False)
        if (current_staging.st_dev, current_staging.st_ino) != staging_identity:
            raise RuntimeError("preserving replaced profile development staging directory")
        os.rmdir(staging_name, dir_fd=staging_parent_fd)
    except BaseException:
        try:
            staged_info = os.stat(fixture.name, dir_fd=staging_fd, follow_symlinks=False)
            try:
                os.stat(fixture.name, dir_fd=workspace_fd, follow_symlinks=False)
                source_present = True
            except FileNotFoundError:
                source_present = False
        except FileNotFoundError:
            staged_info = None
            source_present = True
        if (staged_info is not None
                and (staged_info.st_dev, staged_info.st_ino) == root_identity
                and not source_present):
            try:
                _rename_profile_fixture_noreplace(
                    staging_fd, fixture.name, staging_identity,
                    workspace_fd, fixture.name, workspace_identity)
            except (OSError, RuntimeError):
                pass
        try:
            current_staging = os.stat(
                staging_name, dir_fd=staging_parent_fd, follow_symlinks=False)
            if ((current_staging.st_dev, current_staging.st_ino) == staging_identity
                    and stat.S_ISDIR(current_staging.st_mode)
                    and current_staging.st_uid == owner_uid
                    and stat.S_IMODE(current_staging.st_mode) == 0o700):
                os.rmdir(staging_name, dir_fd=staging_parent_fd)
        except OSError:
            pass
        raise
    finally:
        os.close(staging_fd)
        os.close(staging_parent_fd)
        os.close(workspace_fd)


def _rename_profile_fixture_noreplace(
        source_parent_fd: int, source_name: str,
        source_parent_identity: tuple[int, int],
        target_parent_fd: int, target_name: str,
        target_parent_identity: tuple[int, int]) -> None:
    """Rename between verified directory descriptors without replacing a target."""
    if any(not name or name in (".", "..") or "/" in name
           for name in (source_name, target_name)):
        raise RuntimeError("fixture rename names must be single path components")
    try:
        renameat2 = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError as error:
        raise RuntimeError("safe no-replace fixture rename is unavailable") from error
    renameat2.argtypes = (
        ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    renameat2.restype = ctypes.c_int
    for fd, expected in ((source_parent_fd, source_parent_identity),
                         (target_parent_fd, target_parent_identity)):
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode) or (info.st_dev, info.st_ino) != expected:
            raise RuntimeError("preserving replaced fixture rename directory")
    result = renameat2(
        source_parent_fd, os.fsencode(source_name),
        target_parent_fd, os.fsencode(target_name), 1)
    if result != 0:
        error_number = ctypes.get_errno()
        raise OSError(error_number, os.strerror(error_number), target_name)


def _remove_staged_profile_development_fixture(
        staging_fd: int, fixture_name: str, owner_uid: int, files: dict[str, bytes],
        identities: dict[str, tuple[int, int]]) -> None:
    """Remove validated fixture entries through held descriptors and checked renames."""
    owner_gid = pwd.getpwuid(owner_uid).pw_gid
    expected_keys = {"dir:."}
    expected_keys.update(
        f"dir:{pathlib.PurePosixPath(relative).parent}"
        for relative in files
        if pathlib.PurePosixPath(relative).parent != pathlib.PurePosixPath("."))
    expected_keys.update(f"file:{relative}" for relative in files)
    if set(identities) - {"workspace"} != expected_keys:
        raise RuntimeError(
            "preserving profile development fixture with an invalid identity manifest")

    staging_info = os.fstat(staging_fd)
    staging_identity = (staging_info.st_dev, staging_info.st_ino)
    root_fd = os.open(
        fixture_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
        dir_fd=staging_fd)
    opened_root = os.fstat(root_fd)
    if ((opened_root.st_dev, opened_root.st_ino) != identities["dir:."]
            or opened_root.st_uid != owner_uid or opened_root.st_gid != owner_gid
            or stat.S_IMODE(opened_root.st_mode) != 0o700):
        os.close(root_fd)
        raise RuntimeError("preserving changed profile development fixture directory")
    directory_fds = {".": root_fd}
    file_fds: dict[str, int] = {}
    leased_fds: set[int] = set()
    moved_name = None
    move_restore = None
    previous_sigio = signal.signal(signal.SIGIO, signal.SIG_IGN)
    try:
        for key in sorted(expected_keys):
            if not key.startswith("dir:") or key == "dir:.":
                continue
            relative = key.removeprefix("dir:")
            directory_fd = os.open(
                relative, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=root_fd)
            directory_info = os.fstat(directory_fd)
            if ((directory_info.st_dev, directory_info.st_ino) != identities[key]
                    or directory_info.st_uid != owner_uid
                    or directory_info.st_gid != owner_gid
                    or stat.S_IMODE(directory_info.st_mode) != 0o700):
                os.close(directory_fd)
                raise RuntimeError("preserving changed profile development fixture directory")
            directory_fds[relative] = directory_fd

        for relative, expected in files.items():
            parts = pathlib.PurePosixPath(relative)
            parent_key = str(parts.parent)
            parent_fd = directory_fds[parent_key]
            fd = os.open(
                parts.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=parent_fd)
            file_fds[relative] = fd
            try:
                fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_RDLCK)
            except OSError as error:
                raise RuntimeError("preserving profile development fixture with an active "
                                   "or unsupported writer") from error
            leased_fds.add(fd)
            opened = os.fstat(fd)
            if (not stat.S_ISREG(opened.st_mode)
                    or (opened.st_dev, opened.st_ino) != identities[f"file:{relative}"]
                    or opened.st_uid != owner_uid or opened.st_gid != owner_gid
                    or stat.S_IMODE(opened.st_mode) != 0o600
                    or opened.st_nlink != 1 or opened.st_size != len(expected)):
                raise RuntimeError("preserving changed profile development fixture file")
            observed = bytearray()
            while len(observed) <= len(expected):
                block = os.read(fd, len(expected) + 1 - len(observed))
                if not block:
                    break
                observed.extend(block)
            after = os.fstat(fd)
            current = os.stat(parts.name, dir_fd=parent_fd, follow_symlinks=False)
            if (observed != expected
                    or (after.st_dev, after.st_ino) != identities[f"file:{relative}"]
                    or (current.st_dev, current.st_ino) != identities[f"file:{relative}"]
                    or after.st_size != len(expected) or current.st_size != len(expected)):
                raise RuntimeError("preserving changed profile development fixture file")

        for relative, expected in files.items():
            parts = pathlib.PurePosixPath(relative)
            parent_key = str(parts.parent)
            parent_fd = directory_fds[parent_key]
            parent_identity = identities[f"dir:{parent_key}"]
            quarantine = ".lm-profile-dev-file-" + uuid.uuid4().hex
            _rename_profile_fixture_noreplace(
                parent_fd, parts.name, parent_identity,
                staging_fd, quarantine, staging_identity)
            moved_name = quarantine
            move_restore = (parent_fd, parts.name, parent_identity)
            info = os.stat(quarantine, dir_fd=staging_fd, follow_symlinks=False)
            expected_identity = identities[f"file:{relative}"]
            if (info.st_dev, info.st_ino) != expected_identity:
                _rename_profile_fixture_noreplace(
                    staging_fd, quarantine, staging_identity,
                    parent_fd, parts.name, parent_identity)
                moved_name = None
                move_restore = None
                raise RuntimeError("preserving replaced profile development fixture file")
            fd = os.open(
                quarantine, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=staging_fd)
            try:
                opened = os.fstat(fd)
                observed = bytearray()
                while len(observed) <= len(expected):
                    block = os.read(fd, len(expected) + 1 - len(observed))
                    if not block:
                        break
                    observed.extend(block)
                after = os.fstat(fd)
                if ((opened.st_dev, opened.st_ino) != expected_identity
                        or (after.st_dev, after.st_ino) != expected_identity
                        or observed != expected or after.st_size != len(expected)
                        or after.st_uid != owner_uid or after.st_gid != owner_gid
                        or stat.S_IMODE(after.st_mode) != 0o600 or after.st_nlink != 1):
                    _rename_profile_fixture_noreplace(
                        staging_fd, quarantine, staging_identity,
                        parent_fd, parts.name, parent_identity)
                    moved_name = None
                    move_restore = None
                    raise RuntimeError("preserving changed profile development fixture file")
            finally:
                os.close(fd)
            os.unlink(quarantine, dir_fd=staging_fd)
            moved_name = None
            move_restore = None

        for relative in sorted(directory_fds, key=len, reverse=True):
            if relative == ".":
                continue
            directory_fd = directory_fds[relative]
            if os.listdir(directory_fd):
                raise RuntimeError("preserving unexpected profile development fixture entries")
            quarantine = ".lm-profile-dev-dir-" + uuid.uuid4().hex
            _rename_profile_fixture_noreplace(
                root_fd, relative, identities["dir:."],
                staging_fd, quarantine, staging_identity)
            moved_name = quarantine
            move_restore = (root_fd, relative, identities["dir:."])
            info = os.stat(quarantine, dir_fd=staging_fd, follow_symlinks=False)
            expected_identity = identities[f"dir:{relative}"]
            if (info.st_dev, info.st_ino) != expected_identity:
                _rename_profile_fixture_noreplace(
                    staging_fd, quarantine, staging_identity,
                    root_fd, relative, identities["dir:."])
                moved_name = None
                move_restore = None
                raise RuntimeError("preserving replaced profile development fixture directory")
            if os.listdir(directory_fd):
                _rename_profile_fixture_noreplace(
                    staging_fd, quarantine, staging_identity,
                    root_fd, relative, identities["dir:."])
                moved_name = None
                move_restore = None
                raise RuntimeError("preserving changed profile development fixture directory")
            os.rmdir(quarantine, dir_fd=staging_fd)
            moved_name = None
            move_restore = None

        if os.listdir(root_fd):
            raise RuntimeError("preserving unexpected profile development fixture entries")
        quarantine = ".lm-profile-dev-root-" + uuid.uuid4().hex
        _rename_profile_fixture_noreplace(
            staging_fd, fixture_name, staging_identity,
            staging_fd, quarantine, staging_identity)
        moved_name = quarantine
        move_restore = (staging_fd, fixture_name, staging_identity)
        info = os.stat(quarantine, dir_fd=staging_fd, follow_symlinks=False)
        if (info.st_dev, info.st_ino) != identities["dir:."]:
            _rename_profile_fixture_noreplace(
                staging_fd, quarantine, staging_identity,
                staging_fd, fixture_name, staging_identity)
            moved_name = None
            move_restore = None
            raise RuntimeError("preserving replaced profile development fixture directory")
        if os.listdir(root_fd):
            _rename_profile_fixture_noreplace(
                staging_fd, quarantine, staging_identity,
                staging_fd, fixture_name, staging_identity)
            moved_name = None
            move_restore = None
            raise RuntimeError("preserving changed profile development fixture directory")
        os.rmdir(quarantine, dir_fd=staging_fd)
        moved_name = None
        move_restore = None
    finally:
        if moved_name is not None and move_restore is not None:
            parent_fd, original_name, parent_identity = move_restore
            try:
                _rename_profile_fixture_noreplace(
                    staging_fd, moved_name, staging_identity,
                    parent_fd, original_name, parent_identity)
            except (OSError, RuntimeError):
                # A replacement at the old name is never overwritten.
                pass
        for fd in leased_fds:
            try:
                fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_UNLCK)
            except OSError:
                pass
        for fd in file_fds.values():
            os.close(fd)
        for relative, fd in directory_fds.items():
            if relative != ".":
                os.close(fd)
        os.close(root_fd)
        signal.signal(signal.SIGIO, previous_sigio)

def profile_mcp_store_prepare_command(ticket_store: str) -> str:
    """Build the one bounded guest command that creates a private store directory."""
    if re.fullmatch(re.escape(PROFILE_MCP_STORE_PREFIX) + r"[a-f0-9]{32}",
                    ticket_store) is None:
        raise RuntimeError("native MCP fixture store is outside its fixed guest path")
    script = (
        "import os,stat,sys\n"
        "p=sys.argv[1]\n"
        "os.mkdir(p,0o700)\n"
        "i=os.lstat(p)\n"
        "assert stat.S_ISDIR(i.st_mode) and not stat.S_ISLNK(i.st_mode)\n"
        "assert i.st_uid==os.getuid() and stat.S_IMODE(i.st_mode)==0o700\n"
    )
    return "python3 -I -c " + shlex.quote(script) + " " + shlex.quote(ticket_store)


def profile_mcp_ticket_probe_command(
        action: str, ticket_store: str, marker: str, *, ticket_number: int | None = None) -> str:
    """Use the protected MCP launcher to create/read/validate one disposable ticket."""
    if (action not in ("create", "verify")
            or re.fullmatch(re.escape(PROFILE_MCP_STORE_PREFIX) + r"[a-f0-9]{32}",
                            ticket_store) is None
            or re.fullmatch(r"[a-f0-9]{32}", marker) is None
            or (action == "verify" and (type(ticket_number) is not int or ticket_number < 1))):
        raise RuntimeError("native MCP ticket probe request is outside its fixed form")
    script = r'''import hashlib,json,os,stat,subprocess,sys
request=json.loads(sys.argv[1])
store=request["ticket_store"]
os.umask(0o077)
selected=subprocess.run(["/usr/bin/python3","-I","/usr/local/libexec/mcp-profile-settings.py","--ticket-store"],env={"PATH":"/usr/bin:/bin"},stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,timeout=5,check=True).stdout.strip()
if selected!=store: raise SystemExit("protected ticket-store assignment changed")
def open_store():
 info=os.lstat(store)
 if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o700:
  raise RuntimeError("assigned ticket store identity changed")
 fd=os.open(store,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
 opened=os.fstat(fd)
 if (opened.st_dev,opened.st_ino)!=(info.st_dev,info.st_ino):
  os.close(fd); raise RuntimeError("assigned ticket store changed while opening")
 return fd,opened
def store_names(fd):
 names=[]
 with os.scandir(fd) as entries:
  for entry in entries:
   if len(names)>=256: raise RuntimeError("assigned ticket store has too many entries")
   names.append(entry.name)
 return sorted(names)
def store_size(fd,names):
 total=0
 for name in names:
  if len(os.fsencode(name))>255: raise RuntimeError("assigned ticket-store name exceeded its fixed bound")
  item=os.stat(name,dir_fd=fd,follow_symlinks=False)
  total+=item.st_size
  if (not stat.S_ISREG(item.st_mode) or item.st_uid!=os.getuid()
      or item.st_nlink!=1 or item.st_mode&0o077 or item.st_size>16777216
      or total>67108864):
   raise RuntimeError("assigned ticket store contains an unsafe or oversized entry")
 return total
store_fd,preflight_info=open_store()
try:
 preflight_names=store_names(store_fd)
 store_size(store_fd,preflight_names)
 if request["action"]=="create" and preflight_names:
  raise RuntimeError("new disposable ticket store is not empty")
finally: os.close(store_fd)
server=subprocess.Popen(["/usr/local/libexec/lm-mcp-server"],cwd="/tmp",env={"PATH":"/usr/bin:/bin"},stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,bufsize=1)
def send(value):
 server.stdin.write(json.dumps(value,separators=(",",":"))+"\n"); server.stdin.flush()
def receive(identifier):
 line=server.stdout.readline(65537)
 if not line: raise RuntimeError("protected MCP server closed before its response")
 if len(line)>65536 or not line.endswith("\n"):
  raise RuntimeError("protected MCP response exceeded its fixed bound")
 value=json.loads(line)
 if value.get("id")!=identifier or "error" in value: raise RuntimeError("protected MCP response was invalid")
 return value.get("result",{})
def call(identifier,name,args):
 send({"jsonrpc":"2.0","id":identifier,"method":"tools/call","params":{"name":name,"arguments":args}})
 result=receive(identifier)
 if result.get("isError") or not isinstance(result.get("structuredContent"),dict):
  raise RuntimeError("protected MCP tool failed")
 return result["structuredContent"]
try:
 send({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"profile-update-qualification","version":"1"}}})
 receive(1)
 send({"jsonrpc":"2.0","method":"notifications/initialized"})
 marker=request["marker"]
 if request["action"]=="create":
  created=call(2,"mester_tickets_create",{"area":"ci","type":"feature","title":"Disposable profile update qualification","objective":marker,"acceptance_criteria":["The assigned-store ticket survives a stopped-profile runtime update."],"tests":{"needed":[],"created":["assigned-workspace smoke"],"cases":["MCP ticket readback after runtime update"]}})
  number=created.get("number")
  if type(number) is not int or number<1: raise RuntimeError("protected MCP create returned no ticket number")
  read=call(3,"mester_tickets_get",{"number":number})
 else:
  number=request["ticket_number"]
  read=call(2,"mester_tickets_get",{"number":number})
 if read.get("number")!=number or read.get("title")!="Disposable profile update qualification" or read.get("objective")!=marker:
  raise RuntimeError("assigned-store ticket content did not match its fixture")
 validation=call(4 if request["action"]=="create" else 3,"mester_tickets_validate",{})
 if validation.get("ok") is not True: raise RuntimeError("assigned ticket store validation failed")
finally:
 if server.poll() is None:
  server.terminate()
  try: server.wait(timeout=3)
  except subprocess.TimeoutExpired:
   server.kill(); server.wait(timeout=3)
info=os.lstat(store)
if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o700:
 raise RuntimeError("assigned ticket store identity changed")
digest=hashlib.sha256()
store_fd,store_opened=open_store()
try:
 if (store_opened.st_dev,store_opened.st_ino)!=(preflight_info.st_dev,preflight_info.st_ino):
  raise RuntimeError("assigned ticket store changed before post-engine inventory")
 names=store_names(store_fd)
 if not names: raise RuntimeError("assigned ticket store is empty")
 store_size(store_fd,names)
 for name in names:
  before=os.stat(name,dir_fd=store_fd,follow_symlinks=False)
  fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=store_fd)
  try:
   opened=os.fstat(fd)
   if (before.st_dev,before.st_ino)!=(opened.st_dev,opened.st_ino):
    raise RuntimeError("assigned ticket store entry changed before reading")
   data=bytearray()
   while len(data)<=16777216:
    block=os.read(fd,min(65536,16777217-len(data)))
    if not block: break
    data.extend(block)
   after=os.fstat(fd)
  finally: os.close(fd)
  current=os.stat(name,dir_fd=store_fd,follow_symlinks=False)
  if ((opened.st_dev,opened.st_ino)!=(after.st_dev,after.st_ino)
      or (after.st_dev,after.st_ino)!=(current.st_dev,current.st_ino)
      or after.st_size!=current.st_size or after.st_nlink!=1
      or after.st_size!=before.st_size or len(data)!=before.st_size
      or after.st_mtime_ns!=before.st_mtime_ns or after.st_ctime_ns!=before.st_ctime_ns
      or len(data)>16777216):
   raise RuntimeError("assigned ticket store entry changed while reading")
  digest.update(os.fsencode(name)+b"\0"+data+b"\0")
 final_names=store_names(store_fd)
 final_store=os.fstat(store_fd)
 final_path=os.lstat(store)
 if ((store_opened.st_dev,store_opened.st_ino)!=(final_store.st_dev,final_store.st_ino)
     or (final_store.st_dev,final_store.st_ino)!=(final_path.st_dev,final_path.st_ino)
     or final_store.st_uid!=os.getuid() or stat.S_IMODE(final_store.st_mode)!=0o700
     or final_store.st_mtime_ns!=store_opened.st_mtime_ns
     or final_store.st_ctime_ns!=store_opened.st_ctime_ns or names!=final_names):
  raise RuntimeError("assigned ticket store identity changed during inventory")
finally: os.close(store_fd)
print("PROFILE_MCP_RESULT="+json.dumps({"action":request["action"],"ticket_number":number,"store_sha256":digest.hexdigest(),"validated":True},sort_keys=True,separators=(",",":")))
'''
    payload = {
        "action": action, "ticket_store": ticket_store, "marker": marker,
    }
    if ticket_number is not None:
        payload["ticket_number"] = ticket_number
    compressed = base64.b64encode(
        zlib.compress(script.encode("utf-8"), level=9)).decode("ascii")
    bootstrap = (
        "import base64,zlib;exec(zlib.decompress(base64.b64decode("
        + repr(compressed) + ")))")
    return ("python3 -I -c " + shlex.quote(bootstrap) + " "
            + shlex.quote(json.dumps(payload, sort_keys=True, separators=(",", ":"))))


def pty_tui(env: dict[str, str], *, timeout: int = 45, reporter=None) -> None:
    """Exercise the public TUI route without submitting a prompt or making a model call."""
    try:
        TUI_ACCEPTANCE.qualify_tui(
            [str(REPO / "lab"), "vm", "profile", "tui", PROFILE_NAME], env,
            readiness_timeout=timeout, reporter=reporter, stage=Stage.PROFILE_TUI)
    except TUI_ACCEPTANCE.TuiAcceptanceError as error:
        classification = profile_route_failure_classification("tui")
        raise RuntimeError(f"public profile TUI qualification failed ({classification})") from error


def qualify_profile_tui_independently(instance, env: dict[str, str]
                                      ) -> tuple[str, str, bool, str | None]:
    """Attempt disk persistence setup and TUI independently after VM readiness."""
    marker = f".lm-system-accept-{uuid.uuid4().hex}"
    value = "profile-disk-" + uuid.uuid4().hex
    persistence_failure = None
    try:
        profile_guest_exec(
            instance, SYSTEM_ACCEPTANCE._guest_persistence_marker_command(
                "create", marker, value),
            phase="profile_guest_persistence_create")
    except Exception as error:  # noqa: BLE001 - do not suppress the independent TUI check
        persistence_failure = (
            f"guest disk-persistence fixture failed ({type(error).__name__})")
        print("profile_disk_persistence_fixture=FAIL error="
              f"{type(error).__name__}; continuing independent TUI/lifecycle checks",
              file=sys.stderr, flush=True)

    tui_started = time.monotonic()
    tui_timer = STAGE_REPORTING.StageTimer()
    try:
        with tui_timer.timed_stage(Stage.PROFILE_TUI):
            pty_tui(env, reporter=tui_timer)
    except Exception as error:  # noqa: BLE001 - continue lifecycle after TUI failure
        record_profile_stage(
            "interactive_tui", "FAIL",
            reason=f"{type(error).__name__}: {error}",
            duration_ms=max(0, round((time.monotonic() - tui_started) * 1000)))
        print("profile_tui=FAIL public_tty_route=not-qualified model_calls=0",
              file=sys.stderr, flush=True)
    else:
        record_profile_stage(
            "interactive_tui", "PASS",
            reason="public terminal route rendered and confirmed the unique exit dialog without a model call",
            duration_ms=max(0, round((time.monotonic() - tui_started) * 1000)))
        print("profile_tui=PASS public_tty_route=true "
              "unique_exit_dialog=observed_and_confirmed model_calls=0", flush=True)
    return marker, value, persistence_failure is None, persistence_failure


def verify_profile_network(instance) -> None:
    global PROFILE_QUALIFICATION_PHASE
    PROFILE_QUALIFICATION_PHASE = "profile_network_contract"
    state = SINGLETON_CI.service_state(instance.vm_unit)
    SYSTEM_ACCEPTANCE._network_checks(
        state, ssh_port=instance.ssh_port, proxy_port=instance.proxy_port,
        metrics_port=instance.metrics_port, metrics_socket=str(instance.metrics_socket),
        metrics_user=instance.vm_user, metrics_unit=instance.metrics_unit,
        proxy_unit=instance.proxy_unit,
        state_reader=SINGLETON_CI.service_state)


def profile_workspace_host_file_evidence(path: pathlib.Path) -> dict[str, object]:
    """Capture bounded actual contents and stable host identity for one fixture file."""
    started = time.monotonic_ns()
    try:
        path_info = os.lstat(path)
    except FileNotFoundError as error:
        raise ProfileWorkspaceCoherenceError(
            "host workspace observer did not find the completed fixture") from error
    except OSError as error:
        if error.errno in PROFILE_WORKSPACE_SECURITY_ERRNOS:
            raise ProfileWorkspaceSecurityError(
                f"host workspace observer encountered unsafe access ({error.errno})") from error
        raise ProfileWorkspaceCoherenceError(
            f"host workspace observer failed ({error.errno})") from error
    if not stat.S_ISREG(path_info.st_mode):
        raise ProfileWorkspaceSecurityError(
            "host workspace observer found a non-regular fixture object")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0))
    except FileNotFoundError as error:
        raise ProfileWorkspaceCoherenceError(
            "host workspace observer did not find the completed fixture") from error
    except OSError as error:
        if error.errno in PROFILE_WORKSPACE_SECURITY_ERRNOS:
            raise ProfileWorkspaceSecurityError(
                f"host workspace observer encountered unsafe access ({error.errno})") from error
        raise ProfileWorkspaceCoherenceError(
            f"host workspace observer failed ({error.errno})") from error
    try:
        info = os.fstat(fd)
        content = (os.read(fd, PROFILE_WORKSPACE_EVIDENCE_LIMIT + 1)
                   if stat.S_ISREG(info.st_mode) else b"")
    except OSError as error:
        if error.errno in PROFILE_WORKSPACE_SECURITY_ERRNOS:
            raise ProfileWorkspaceSecurityError(
                f"host workspace observer encountered unsafe access ({error.errno})") from error
        raise ProfileWorkspaceCoherenceError(
            f"host workspace observer failed ({error.errno})") from error
    finally:
        os.close(fd)
    return {
        "device": info.st_dev, "inode": info.st_ino, "size": info.st_size,
        "mode": stat.S_IMODE(info.st_mode), "uid": info.st_uid, "gid": info.st_gid,
        "regular": stat.S_ISREG(info.st_mode),
        "mtime_ns": info.st_mtime_ns,
        "content_b64": base64.b64encode(content[:PROFILE_WORKSPACE_EVIDENCE_LIMIT]).decode("ascii"),
        "content_truncated": len(content) > PROFILE_WORKSPACE_EVIDENCE_LIMIT,
        "host_read_elapsed_ns": max(0, time.monotonic_ns() - started),
    }


def profile_workspace_guest_file_evidence(
        instance, leaf: str, *, phase: str) -> dict[str, object]:
    """Read a fresh guest FD and return bounded real bytes plus stat identity."""
    single_leaf = (type(leaf) is str
                   and re.fullmatch(r"[A-Za-z0-9._-]{1,128}", leaf) is not None
                   and leaf not in (".", ".."))
    secondary_leaf = (type(leaf) is str
                      and leaf in PROFILE_WORKSPACE_SECONDARY_GID_LEAVES)
    if not single_leaf and not secondary_leaf:
        raise ProfileWorkspaceEvidenceInvalid(
            "workspace evidence requires one allowlisted relative path")
    script = (
        "import base64,errno,json,os,stat,time\n"
        f"path='/workspace/{leaf}'\n"
        "started=time.monotonic_ns()\n"
        "path_info=os.lstat(path)\n"
        "if not stat.S_ISREG(path_info.st_mode):\n"
        " raise PermissionError(errno.EACCES,'unsafe workspace file type')\n"
        "fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)\n"
        "try:\n"
        " st=os.fstat(fd); data=os.read(fd,4097) if stat.S_ISREG(st.st_mode) else b''\n"
        "finally: os.close(fd)\n"
        "print(json.dumps({'device':st.st_dev,'inode':st.st_ino,'size':st.st_size,"
        "'mode':stat.S_IMODE(st.st_mode),'uid':st.st_uid,'gid':st.st_gid,"
        "'regular':stat.S_ISREG(st.st_mode),"
        "'mtime_ns':st.st_mtime_ns,'content_b64':base64.b64encode(data[:4096]).decode('ascii'),"
        "'content_truncated':len(data)>4096,"
        "'guest_open_elapsed_ns':max(0,time.monotonic_ns()-started)},"
        "sort_keys=True,separators=(',',':')))\n"
    )
    raw = profile_workspace_exec(
        instance, "python3 -I -c " + shlex.quote(script), phase=phase)
    try:
        evidence = json.loads(raw.decode("ascii"))
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ProfileWorkspaceEvidenceInvalid("guest workspace evidence was malformed") from error
    required = {"device", "inode", "size", "mode", "uid", "gid", "regular", "mtime_ns",
                "content_b64", "content_truncated", "guest_open_elapsed_ns"}
    if type(evidence) is not dict or set(evidence) != required:
        raise ProfileWorkspaceEvidenceInvalid("guest workspace evidence fields were invalid")
    if (type(evidence["content_b64"]) is not str
            or len(evidence["content_b64"]) > 4 * ((PROFILE_WORKSPACE_EVIDENCE_LIMIT + 2) // 3)
            or type(evidence["content_truncated"]) is not bool
            or type(evidence["regular"]) is not bool
            or any(type(evidence[key]) is not int or evidence[key] < 0
                   for key in ("device", "inode", "size", "mode", "uid", "gid",
                               "mtime_ns", "guest_open_elapsed_ns"))):
        raise ProfileWorkspaceEvidenceInvalid("guest workspace evidence values were invalid")
    return evidence


def profile_workspace_exec(instance, command: str, *, phase: str) -> bytes:
    """Run one fixed workspace Python probe and preserve typed filesystem failures."""
    argv = shlex.split(command)
    if len(argv) != 4 or argv[:3] != ["python3", "-I", "-c"]:
        raise ProfileWorkspaceEvidenceInvalid("workspace probe was outside its fixed Python form")
    error_prefix = "LM_PROFILE_WORKSPACE_OSERROR="
    wrapped = (
        "import json\n"
        "try:\n"
        f" exec(compile({argv[3]!r},'<profile-workspace-probe>','exec'),"
        "{'__name__':'__main__'})\n"
        "except OSError as error:\n"
        f" print(" + repr(error_prefix) + " + json.dumps({'errno':error.errno},"
        "separators=(',',':')))\n"
    )
    try:
        raw = profile_guest_exec(
            instance, shlex.join(("python3", "-I", "-c", wrapped)), phase=phase)
    except ProfileWorkspaceEvidenceInvalid:
        raise
    except RuntimeError as error:
        raise ProfileWorkspaceCoherenceError(
            f"workspace probe command did not complete during {phase} "
            f"({type(error).__name__})") from error
    lines = raw.decode("utf-8", "replace").splitlines()
    error_lines = [line[len(error_prefix):] for line in lines
                   if line.startswith(error_prefix)]
    if error_lines:
        if len(error_lines) != 1:
            raise ProfileWorkspaceEvidenceInvalid("workspace probe returned multiple OS errors")
        try:
            error_record = json.loads(error_lines[0])
        except json.JSONDecodeError as error:
            raise ProfileWorkspaceEvidenceInvalid("workspace probe OS error was malformed") from error
        error_number = error_record.get("errno") if type(error_record) is dict else None
        if type(error_number) is not int or error_number < 0:
            raise ProfileWorkspaceEvidenceInvalid("workspace probe OS error value was invalid")
        if error_number in PROFILE_WORKSPACE_SECURITY_ERRNOS:
            raise ProfileWorkspaceSecurityError(
                f"guest workspace operation encountered unsafe access ({error_number})")
        if error_number == errno.ENOENT:
            raise ProfileWorkspaceCoherenceError(
                f"guest workspace observer did not find the completed fixture during {phase}")
        raise ProfileWorkspaceCoherenceError(
            f"guest workspace operation failed during {phase} ({error_number})")
    return raw


def profile_workspace_no_sync_guest_exec(instance, command: str, *, operation: str) -> None:
    """Adapt the shared fixed no-sync commands to the named-profile route."""
    phases = {
        "verify_workspace_host_write_close_without_sync":
            "profile_workspace_no_sync_host_observation",
        "verify_workspace_guest_write_close_without_sync":
            "profile_workspace_no_sync_guest_observation",
    }
    phase = phases.get(operation)
    if phase is None:
        raise ValueError("shared workspace no-sync operation is not registered")
    profile_workspace_exec(instance, command, phase=phase)


def verify_profile_workspace_no_sync(instance, workspace: pathlib.Path) -> None:
    """Run both no-fsync directions through the common probe and profile executor."""
    try:
        SYSTEM_ACCEPTANCE.workspace_immediate_no_sync_probe(
            workspace, owner_uid=instance.owner_uid,
            owner_gid=pwd.getpwuid(instance.owner_uid).pw_gid,
            guest_exec=profile_workspace_no_sync_guest_exec,
            guest_context=instance)
    except SYSTEM_ACCEPTANCE.WorkspaceNoSyncSecurityError as error:
        raise ProfileWorkspaceSecurityError(str(error)) from error
    except SYSTEM_ACCEPTANCE.AcceptanceError as error:
        raise ProfileWorkspaceCoherenceError(str(error)) from error


def profile_workspace_require_file_security(
        operation: str, host: dict[str, object], guest: dict[str, object] | None, *,
        owner_uid: int, owner_gid: int, mode: int,
        guest_gid: int = 1000) -> None:
    """Fail closed on file type, UID/GID mapping, or permission mismatches."""
    issues = []
    if host.get("regular") is not True:
        issues.append("host_type")
    if host.get("uid") != owner_uid:
        issues.append("host_uid")
    if host.get("gid") != owner_gid:
        issues.append("host_gid")
    if host.get("mode") != mode:
        issues.append("host_mode")
    if guest is not None:
        if guest.get("regular") is not True:
            issues.append("guest_type")
        if guest.get("uid") != 1000:
            issues.append("guest_uid")
        if guest.get("gid") != guest_gid:
            issues.append("guest_gid")
        if guest.get("mode") != mode:
            issues.append("guest_mode")
    if issues:
        record = {
            "operation": operation, "result": "FAIL", "failure_class": "security",
            "issues": issues, "host": host, "guest": guest,
        }
        print("profile_workspace_security_evidence=" + json.dumps(
            record, sort_keys=True, separators=(",", ":")), flush=True)
        raise ProfileWorkspaceSecurityError(
            f"workspace file security contract failed during {operation}: {','.join(issues)}")


def profile_workspace_fixture_name(filename: str) -> str:
    """Accept one fixed-shape workspace leaf for independent qualification fixtures."""
    if (type(filename) is not str
            or re.fullmatch(r"[A-Za-z0-9._-]{1,128}", filename) is None
            or filename in (".", "..")):
        raise ProfileWorkspaceEvidenceInvalid(
            "workspace fixture requires one safe relative filename")
    return filename


def create_profile_workspace_host_fixture(
        workspace: pathlib.Path, filename: str, expected: bytes, *,
        owner_uid: int, owner_gid: int, mode: int) -> pathlib.Path:
    """Create one exclusive host fixture; callers own distinct filenames and payloads."""
    filename = profile_workspace_fixture_name(filename)
    if (type(expected) is not bytes or not expected
            or len(expected) > PROFILE_WORKSPACE_EVIDENCE_LIMIT
            or type(owner_uid) is not int or type(owner_gid) is not int
            or type(mode) is not int or mode not in (0o600, 0o640)):
        raise ProfileWorkspaceEvidenceInvalid("workspace fixture parameters are invalid")
    path = workspace / filename
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_CLOEXEC", 0), mode)
    try:
        os.fchown(fd, -1, owner_gid)
        os.fchmod(fd, mode)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner_uid
                or info.st_gid != owner_gid or stat.S_IMODE(info.st_mode) != mode
                or info.st_nlink != 1):
            raise ProfileWorkspaceSecurityError(
                "new host workspace fixture has unsafe identity or permissions")
        view = memoryview(expected)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise ProfileWorkspaceCoherenceError(
                    "host workspace fixture write made no progress")
            view = view[written:]
    finally:
        os.close(fd)
    return path


def profile_workspace_fixture_matches(
        host: dict[str, object], guest: dict[str, object] | None, expected: bytes, *,
        expected_host_identity: tuple[int, int] | None = None,
        expected_guest_identity: tuple[int, int] | None = None) -> bool:
    """Compare exact bytes, sizes, and optional view-local identities for one fixture."""
    host_identity = (host.get("device"), host.get("inode"))
    host_matches = (
        not host.get("content_truncated")
        and base64.b64decode(host["content_b64"], validate=True) == expected
        and host.get("size") == len(expected)
        and (expected_host_identity is None or host_identity == expected_host_identity))
    if guest is None:
        return host_matches
    guest_identity = (guest.get("device"), guest.get("inode"))
    return (
        host_matches and not guest.get("content_truncated")
        and base64.b64decode(guest["content_b64"], validate=True) == expected
        and guest.get("size") == len(expected)
        and (expected_guest_identity is None or guest_identity == expected_guest_identity))


def profile_workspace_fixture_evidence(
        instance, path: pathlib.Path, *, phase: str, operation: str,
        expected: bytes, owner_uid: int, owner_gid: int, mode: int,
        guest: bool = True,
        expected_host_identity: tuple[int, int] | None = None,
        expected_guest_identity: tuple[int, int] | None = None
        ) -> tuple[dict[str, object], dict[str, object] | None, bool]:
    """Read one caller-named fixture from host and (when assigned) guest views."""
    profile_workspace_fixture_name(path.name)
    host_evidence = profile_workspace_host_file_evidence(path)
    guest_evidence = (profile_workspace_guest_file_evidence(
        instance, path.name, phase=phase) if guest else None)
    profile_workspace_require_file_security(
        operation, host_evidence, guest_evidence,
        owner_uid=owner_uid, owner_gid=owner_gid, mode=mode)
    passed = profile_workspace_fixture_matches(
        host_evidence, guest_evidence, expected,
        expected_host_identity=expected_host_identity,
        expected_guest_identity=expected_guest_identity)
    return host_evidence, guest_evidence, passed


def prepare_profile_workspace_fixture(
        instance, workspace: pathlib.Path, filename: str, expected: bytes, *,
        phase: str, operation: str, owner_uid: int, owner_gid: int,
        mode: int) -> tuple[pathlib.Path, dict[str, object], dict[str, object] | None, bool]:
    """Create and independently read back one named host/guest qualification fixture."""
    path = create_profile_workspace_host_fixture(
        workspace, filename, expected, owner_uid=owner_uid, owner_gid=owner_gid, mode=mode)
    host, guest, passed = profile_workspace_fixture_evidence(
        instance, path, phase=phase, operation=operation, expected=expected,
        owner_uid=owner_uid, owner_gid=owner_gid, mode=mode)
    return path, host, guest, passed


def profile_workspace_emit_coherence_evidence(operation: str, host: object, guest: object,
                                               *, passed: bool,
                                               initiator_to_cross_view_observation_ns: int) -> None:
    record = {
        "operation": operation, "result": "PASS" if passed else "FAIL",
        "sync_before_observation": "not_requested",
        "initiator_to_cross_view_observation_ns": max(
            0, initiator_to_cross_view_observation_ns),
        "host": host, "guest": guest,
    }
    print("profile_workspace_coherence_evidence=" + json.dumps(
        record, sort_keys=True, separators=(",", ":")), flush=True)
    if not passed:
        raise ProfileWorkspaceCoherenceError(
            f"immediate workspace coherence failed during {operation}; "
            "bounded host/guest bytes, sizes, identities, and timings were emitted")


def profile_workspace_guest_directory_evidence(instance, *, phase: str) -> list[str]:
    script = (
        "import json,os\n"
        "names=sorted(name for name in os.listdir('/workspace') "
        "if name.startswith('.profile-coherence-'))\n"
        "print(json.dumps(names,separators=(',',':')))\n"
    )
    raw = profile_workspace_exec(
        instance, "python3 -I -c " + shlex.quote(script), phase=phase)
    try:
        names = json.loads(raw.decode("ascii"))
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ProfileWorkspaceEvidenceInvalid("guest workspace directory evidence was malformed") from error
    if (type(names) is not list or len(names) > 16
            or any(type(name) is not str
                   or re.fullmatch(r"\.profile-coherence-[a-z-]{1,32}", name) is None
                   for name in names)):
        raise ProfileWorkspaceEvidenceInvalid("guest workspace directory evidence was invalid")
    return names


def profile_workspace_host_directory_evidence(workspace: pathlib.Path) -> list[str]:
    names = sorted(name for name in os.listdir(workspace)
                   if name.startswith(".profile-coherence-"))
    if (len(names) > 16
            or any(re.fullmatch(r"\.profile-coherence-[a-z-]{1,32}", name) is None
                   for name in names)):
        raise ProfileWorkspaceEvidenceInvalid("host workspace directory evidence was invalid")
    return names


def verify_profile_workspace_immediate_coherence(
        instance, workspace: pathlib.Path, host_file: pathlib.Path,
        initial_host_identity: tuple[int, int], initial_guest_identity: tuple[int, int],
        expected: str) -> None:
    """Probe completed data, metadata, and directory operations without delay or retry."""
    expected_bytes = expected.encode("ascii")
    host_started = time.monotonic_ns()
    host_fd = os.open(host_file, os.O_WRONLY | os.O_APPEND
                      | getattr(os, "O_NOFOLLOW", 0)
                      | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        info = os.fstat(host_fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != instance.owner_uid
                or info.st_gid != pwd.getpwuid(instance.owner_uid).pw_gid
                or stat.S_IMODE(info.st_mode) != 0o600):
            raise ProfileWorkspaceSecurityError(
                "host append target has unsafe type, identity, or permissions")
        data = b"-host-" + expected_bytes
        view = memoryview(data)
        while view:
            count = os.write(host_fd, view)
            if count <= 0:
                raise RuntimeError("host workspace append made no progress")
            view = view[count:]
    finally:
        os.close(host_fd)
    host = profile_workspace_host_file_evidence(host_file)
    guest = profile_workspace_guest_file_evidence(
        instance, host_file.name, phase="profile_workspace_host_append_guest_read")
    profile_workspace_require_file_security(
        "host-append-then-new-guest-open", host, guest,
        owner_uid=instance.owner_uid, owner_gid=pwd.getpwuid(instance.owner_uid).pw_gid,
        mode=0o600)
    actual_guest = base64.b64decode(guest["content_b64"], validate=True)
    expected_host_edit = expected_bytes + b"-host-" + expected_bytes
    passed = (
        not host["content_truncated"] and not guest["content_truncated"]
        and base64.b64decode(host["content_b64"], validate=True) == expected_host_edit
        and actual_guest == expected_host_edit
        and host["size"] == guest["size"] == len(expected_host_edit)
        and (host["device"], host["inode"]) == initial_host_identity
        and (guest["device"], guest["inode"]) == initial_guest_identity
    )
    profile_workspace_emit_coherence_evidence(
        "host-append-then-new-guest-open", host, guest, passed=passed,
        initiator_to_cross_view_observation_ns=max(0, time.monotonic_ns() - host_started))

    guest_started = time.monotonic_ns()
    guest_append_script = (
        "import errno,os,stat\n"
        f"p='/workspace/{host_file.name}'\n"
        "fd=os.open(p,os.O_WRONLY|os.O_APPEND|os.O_NOFOLLOW|os.O_NONBLOCK)\n"
        "try:\n"
        " st=os.fstat(fd)\n"
        " if (not stat.S_ISREG(st.st_mode) or st.st_uid!=1000 or st.st_gid!=1000 "
        "or stat.S_IMODE(st.st_mode)!=0o600):\n"
        "  raise PermissionError(errno.EACCES,'unsafe workspace file')\n"
        f" data={('-guest-' + expected)!r}.encode('ascii')\n"
        " view=memoryview(data)\n"
        " while view:\n"
        "  count=os.write(fd,view)\n"
        "  if count<=0: raise OSError('append made no progress')\n"
        "  view=view[count:]\n"
        "finally: os.close(fd)\n"
    )
    profile_workspace_exec(
        instance, "python3 -I -c " + shlex.quote(guest_append_script),
        phase="profile_workspace_guest_append")
    guest = profile_workspace_guest_file_evidence(
        instance, host_file.name, phase="profile_workspace_guest_append_readback")
    host = profile_workspace_host_file_evidence(host_file)
    expected_guest_edit = expected_host_edit + b"-guest-" + expected_bytes
    profile_workspace_require_file_security(
        "guest-append-then-new-host-open", host, guest,
        owner_uid=instance.owner_uid, owner_gid=pwd.getpwuid(instance.owner_uid).pw_gid,
        mode=0o600)
    passed = (
        not host["content_truncated"] and not guest["content_truncated"]
        and base64.b64decode(host["content_b64"], validate=True) == expected_guest_edit
        and base64.b64decode(guest["content_b64"], validate=True) == expected_guest_edit
        and guest["size"] == len(expected_guest_edit)
        and (host["device"], host["inode"]) == initial_host_identity
        and (guest["device"], guest["inode"]) == initial_guest_identity
    )
    profile_workspace_emit_coherence_evidence(
        "guest-append-then-new-host-open", host, guest, passed=passed,
        initiator_to_cross_view_observation_ns=max(0, time.monotonic_ns() - guest_started))

    host_timestamp = 1_700_000_000_123_456_789
    host_started = time.monotonic_ns()
    host_fd = os.open(host_file, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                      | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        info = os.fstat(host_fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != instance.owner_uid
                or info.st_gid != pwd.getpwuid(instance.owner_uid).pw_gid
                or stat.S_IMODE(info.st_mode) != 0o600):
            raise ProfileWorkspaceSecurityError(
                "host metadata target has unsafe type, identity, or permissions")
        os.fchmod(host_fd, 0o640)
        os.utime(host_fd, ns=(host_timestamp, host_timestamp))
    finally:
        os.close(host_fd)
    host = profile_workspace_host_file_evidence(host_file)
    guest = profile_workspace_guest_file_evidence(
        instance, host_file.name, phase="profile_workspace_host_metadata_guest_stat")
    profile_workspace_require_file_security(
        "host-chmod-utime-then-guest-stat", host, guest,
        owner_uid=instance.owner_uid, owner_gid=pwd.getpwuid(instance.owner_uid).pw_gid,
        mode=0o640)
    passed = (host["mode"] == guest["mode"] == 0o640
              and host["mtime_ns"] == guest["mtime_ns"] == host_timestamp
              and base64.b64decode(host["content_b64"], validate=True) == expected_guest_edit
              and base64.b64decode(guest["content_b64"], validate=True) == expected_guest_edit
              and (guest["device"], guest["inode"]) == initial_guest_identity)
    profile_workspace_emit_coherence_evidence(
        "host-chmod-utime-then-guest-stat", host, guest, passed=passed,
        initiator_to_cross_view_observation_ns=max(0, time.monotonic_ns() - host_started))

    guest_timestamp = 1_710_000_000_987_654_321
    guest_started = time.monotonic_ns()
    guest_metadata_script = (
        "import errno,os,stat\n"
        f"p='/workspace/{host_file.name}'\n"
        "fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)\n"
        "try:\n"
        " st=os.fstat(fd)\n"
        " if (not stat.S_ISREG(st.st_mode) or st.st_uid!=1000 or st.st_gid!=1000 "
        "or stat.S_IMODE(st.st_mode)!=0o640):\n"
        "  raise PermissionError(errno.EACCES,'unsafe workspace file')\n"
        " os.fchmod(fd,0o600)\n"
        f" os.utime(fd,ns=({guest_timestamp},{guest_timestamp}))\n"
        "finally: os.close(fd)\n"
    )
    profile_workspace_exec(
        instance, "python3 -I -c " + shlex.quote(guest_metadata_script),
        phase="profile_workspace_guest_metadata")
    host = profile_workspace_host_file_evidence(host_file)
    guest = profile_workspace_guest_file_evidence(
        instance, host_file.name, phase="profile_workspace_guest_metadata_stat")
    profile_workspace_require_file_security(
        "guest-chmod-utime-then-host-stat", host, guest,
        owner_uid=instance.owner_uid, owner_gid=pwd.getpwuid(instance.owner_uid).pw_gid,
        mode=0o600)
    passed = (host["mode"] == guest["mode"] == 0o600
              and host["mtime_ns"] == guest["mtime_ns"] == guest_timestamp
              and base64.b64decode(host["content_b64"], validate=True) == expected_guest_edit
              and base64.b64decode(guest["content_b64"], validate=True) == expected_guest_edit
              and (host["device"], host["inode"]) == initial_host_identity
              and (guest["device"], guest["inode"]) == initial_guest_identity)
    profile_workspace_emit_coherence_evidence(
        "guest-chmod-utime-then-host-stat", host, guest, passed=passed,
        initiator_to_cross_view_observation_ns=max(0, time.monotonic_ns() - guest_started))

    host_name = ".profile-coherence-host-created"
    host_renamed = ".profile-coherence-host-renamed"
    guest_name = ".profile-coherence-guest-created"
    guest_renamed = ".profile-coherence-guest-renamed"
    host_path = workspace / host_name
    guest_path = workspace / guest_name
    host_started = time.monotonic_ns()
    host_fd = os.open(host_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                      | getattr(os, "O_NOFOLLOW", 0)
                      | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        os.fchown(host_fd, -1, pwd.getpwuid(instance.owner_uid).pw_gid)
        os.write(host_fd, b"host-entry")
    finally:
        os.close(host_fd)
    host_info = profile_workspace_host_file_evidence(host_path)
    guest_info = profile_workspace_guest_file_evidence(
        instance, host_name, phase="profile_workspace_host_create_guest_stat")
    profile_workspace_require_file_security(
        "host-create-then-guest-readdir", host_info, guest_info,
        owner_uid=instance.owner_uid, owner_gid=pwd.getpwuid(instance.owner_uid).pw_gid,
        mode=0o600)
    host_names = profile_workspace_host_directory_evidence(workspace)
    guest_names = profile_workspace_guest_directory_evidence(
        instance, phase="profile_workspace_host_create_guest_readdir")
    passed = (host_name in host_names and host_name in guest_names
              and host_renamed not in guest_names)
    profile_workspace_emit_coherence_evidence(
        "host-create-then-guest-readdir",
        {"name": host_name, "device": host_info["device"], "inode": host_info["inode"],
         "size": host_info["size"], "entries": host_names},
        {"entries": guest_names}, passed=passed,
        initiator_to_cross_view_observation_ns=max(0, time.monotonic_ns() - host_started))

    guest_started = time.monotonic_ns()
    profile_workspace_exec(
        instance,
        "python3 -I -c " + shlex.quote(
            "import os; p='/workspace/" + guest_name + "'; "
            "fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600); "
            "os.write(fd,b'guest-entry'); os.close(fd)"),
        phase="profile_workspace_guest_create")
    host_guest_create = profile_workspace_host_file_evidence(guest_path)
    guest_guest_create = profile_workspace_guest_file_evidence(
        instance, guest_name, phase="profile_workspace_guest_create_readback")
    profile_workspace_require_file_security(
        "guest-create-then-new-host-open", host_guest_create, guest_guest_create,
        owner_uid=instance.owner_uid, owner_gid=pwd.getpwuid(instance.owner_uid).pw_gid,
        mode=0o600)
    passed = (host_guest_create["regular"] and guest_guest_create["regular"]
              and base64.b64decode(host_guest_create["content_b64"], validate=True)
              == b"guest-entry"
              and base64.b64decode(guest_guest_create["content_b64"], validate=True)
              == b"guest-entry"
              and host_guest_create["size"] == guest_guest_create["size"]
              == len(b"guest-entry"))
    profile_workspace_emit_coherence_evidence(
        "guest-create-then-new-host-open", host_guest_create, guest_guest_create,
        passed=passed, initiator_to_cross_view_observation_ns=max(0, time.monotonic_ns() - guest_started))

    host_started = time.monotonic_ns()
    os.rename(host_path, workspace / host_renamed)
    guest_names = profile_workspace_guest_directory_evidence(
        instance, phase="profile_workspace_host_rename_guest_readdir")
    host_names = profile_workspace_host_directory_evidence(workspace)
    host_renamed_evidence = profile_workspace_host_file_evidence(workspace / host_renamed)
    guest_renamed_evidence = profile_workspace_guest_file_evidence(
        instance, host_renamed, phase="profile_workspace_host_rename_guest_stat")
    profile_workspace_require_file_security(
        "host-rename-then-guest-readdir", host_renamed_evidence, guest_renamed_evidence,
        owner_uid=instance.owner_uid, owner_gid=pwd.getpwuid(instance.owner_uid).pw_gid,
        mode=0o600)
    passed = (host_renamed in host_names and host_name not in host_names
              and host_renamed in guest_names and host_name not in guest_names)
    profile_workspace_emit_coherence_evidence(
        "host-rename-then-guest-readdir", {"entries": host_names},
        {"entries": guest_names}, passed=passed,
        initiator_to_cross_view_observation_ns=max(0, time.monotonic_ns() - host_started))

    guest_started = time.monotonic_ns()
    profile_workspace_exec(
        instance,
        "python3 -I -c " + shlex.quote(
            "import os; os.rename('/workspace/" + guest_name + "','/workspace/"
            + guest_renamed + "')"),
        phase="profile_workspace_guest_rename")
    host_names = profile_workspace_host_directory_evidence(workspace)
    guest_names = profile_workspace_guest_directory_evidence(
        instance, phase="profile_workspace_guest_rename_readback")
    host_guest_renamed = profile_workspace_host_file_evidence(workspace / guest_renamed)
    guest_guest_renamed = profile_workspace_guest_file_evidence(
        instance, guest_renamed, phase="profile_workspace_guest_rename_readback")
    profile_workspace_require_file_security(
        "guest-rename-then-host-stat", host_guest_renamed, guest_guest_renamed,
        owner_uid=instance.owner_uid, owner_gid=pwd.getpwuid(instance.owner_uid).pw_gid,
        mode=0o600)
    old_guest_exists = guest_path.exists()
    passed = (not old_guest_exists
              and guest_renamed in host_names and guest_name not in host_names
              and guest_renamed in guest_names and guest_name not in guest_names
              and host_guest_renamed["size"] == len(b"guest-entry")
              and guest_guest_renamed["size"] == len(b"guest-entry")
              and base64.b64decode(host_guest_renamed["content_b64"], validate=True)
              == b"guest-entry"
              and base64.b64decode(guest_guest_renamed["content_b64"], validate=True)
              == b"guest-entry")
    profile_workspace_emit_coherence_evidence(
        "guest-rename-then-host-stat",
        {"old_name_exists": old_guest_exists, "new_name": guest_renamed,
         "device": host_guest_renamed["device"], "inode": host_guest_renamed["inode"],
         "size": host_guest_renamed["size"]},
        {"entries": guest_names}, passed=passed,
        initiator_to_cross_view_observation_ns=max(0, time.monotonic_ns() - guest_started))

    guest_started = time.monotonic_ns()
    profile_workspace_exec(
        instance, "python3 -I -c " + shlex.quote(
            "import os; os.unlink('/workspace/" + guest_renamed + "')"),
        phase="profile_workspace_guest_unlink")
    host_names = profile_workspace_host_directory_evidence(workspace)
    guest_names = profile_workspace_guest_directory_evidence(
        instance, phase="profile_workspace_guest_unlink_readback")
    guest_unlink_exists = (workspace / guest_renamed).exists()
    passed = (not guest_unlink_exists and guest_renamed not in host_names
              and guest_renamed not in guest_names)
    profile_workspace_emit_coherence_evidence(
        "guest-unlink-then-host-stat", {"entries": host_names},
        {"entries": guest_names}, passed=passed,
        initiator_to_cross_view_observation_ns=max(0, time.monotonic_ns() - guest_started))

    host_started = time.monotonic_ns()
    (workspace / host_renamed).unlink()
    host_names = profile_workspace_host_directory_evidence(workspace)
    guest_names = profile_workspace_guest_directory_evidence(
        instance, phase="profile_workspace_host_unlink_guest_readdir")
    passed = (host_renamed not in host_names and host_name not in host_names
              and host_renamed not in guest_names and host_name not in guest_names)
    profile_workspace_emit_coherence_evidence(
        "host-unlink-then-guest-readdir", {"entries": host_names},
        {"entries": guest_names}, passed=passed,
        initiator_to_cross_view_observation_ns=max(0, time.monotonic_ns() - host_started))


def verify_profile_workspace(instance, workspace: pathlib.Path, expected: str) -> pathlib.Path:
    """Keep ordinary workspace I/O failures functional, but stop on security errors."""
    try:
        return _verify_profile_workspace(instance, workspace, expected)
    except (ProfileWorkspaceCoherenceError, ProfileWorkspaceSecurityError,
            ProfileWorkspaceEvidenceInvalid):
        raise
    except OSError as error:
        if error.errno in PROFILE_WORKSPACE_SECURITY_ERRNOS:
            raise ProfileWorkspaceSecurityError(
                f"host workspace operation encountered unsafe access ({error.errno})") from error
        raise ProfileWorkspaceCoherenceError(
            f"host workspace operation failed ({error.errno})") from error


def _verify_profile_workspace(instance, workspace: pathlib.Path, expected: str) -> pathlib.Path:
    """Own the mutable coherence fixture and guest output, never the reassignment sentinel."""
    global PROFILE_QUALIFICATION_PHASE
    PROFILE_QUALIFICATION_PHASE = "profile_workspace_fixture"
    verify_profile_workspace_no_sync(instance, workspace)
    host_filename = profile_workspace_fixture_name(".profile-coherence-fixture")
    guest_filename = profile_workspace_fixture_name(".profile-guest-fixture")
    owner_gid = pwd.getpwuid(instance.owner_uid).pw_gid
    initial_bytes = expected.encode("ascii")
    host_input, host_evidence, guest_evidence, passed = prepare_profile_workspace_fixture(
        instance, workspace, host_filename, initial_bytes,
        phase="profile_guest_workspace_identity_baseline",
        operation="host-write-close-new-guest-open",
        owner_uid=instance.owner_uid, owner_gid=owner_gid, mode=0o600)
    profile_workspace_emit_coherence_evidence(
        "host-write-close-new-guest-open", host_evidence, guest_evidence,
        passed=passed, initiator_to_cross_view_observation_ns=0)
    if guest_evidence is None:
        raise ProfileWorkspaceEvidenceInvalid("guest workspace fixture evidence is unavailable")
    host_identity = (host_evidence["device"], host_evidence["inode"])
    guest_identity = (guest_evidence["device"], guest_evidence["inode"])
    guest_output = guest_filename
    profile_workspace_exec(
        instance, SYSTEM_ACCEPTANCE.guest_workspace_write_close_command(
            guest_output, "guest-workspace-" + expected),
        phase="profile_guest_workspace_write")
    written = workspace / guest_output
    verify_profile_workspace_immediate_coherence(
        instance, workspace, host_input, host_identity, guest_identity, expected)
    return written


def profile_workspace_secondary_gid(owner_uid: int) -> tuple[int, int]:
    """Select a real enrolled secondary GID, not a synthetic guest membership.

    The bootstrap contract orders the deduplicated owner supplementary GIDs
    numerically at namespace GID 1001+. A fixture must use an inherited host
    membership as well, so ordinary unprivileged host editing can be exercised.
    No membership, ownership, ACL, or permission repair is performed on user data.
    """
    owner = pwd.getpwuid(owner_uid)
    gids = os.getgrouplist(owner.pw_name, owner.pw_gid)
    secondary = WORKSPACE_POLICY.owner_secondary_gids(owner.pw_gid, gids)
    inherited = set(os.getgroups())
    for index, gid in enumerate(secondary):
        if gid in inherited:
            return gid, 1001 + index
    raise RuntimeError("secondary-GID qualification requires an inherited owner supplementary group")


def profile_workspace_secondary_gid_script(expected: str, guest_gid: int) -> str:
    """Real guest FUSE requests; owner permission bits, never group-only 0060."""
    return (
        "import errno,os,stat\n"
        "root='/workspace/.profile-secondary-gid'\n"
        "source=root+'/host'\n"
        "fd=os.open(source,os.O_RDWR|os.O_APPEND|os.O_NOFOLLOW|os.O_NONBLOCK)\n"
        "try:\n"
        " st=os.fstat(fd)\n"
        f" if (not stat.S_ISREG(st.st_mode) or st.st_uid!=1000 or st.st_gid!={guest_gid} "
        "or stat.S_IMODE(st.st_mode)!=0o600):\n"
        "  raise PermissionError(errno.EACCES,'unsafe secondary-GID fixture metadata')\n"
        f" if os.read(fd,4096)!={expected!r}.encode('ascii'):\n"
        "  raise RuntimeError('secondary-GID fixture content mismatch')\n"
        f" data={('-guest-' + expected)!r}.encode('ascii')\n"
        " view=memoryview(data)\n"
        " while view:\n"
        "  count=os.write(fd,view)\n"
        "  if count<=0: raise OSError('secondary-GID write made no progress')\n"
        "  view=view[count:]\n"
        "finally: os.close(fd)\n"
        "os.rename(source,root+'/renamed')\n"
        "fd=os.open(root+'/guest',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)\n"
        "try:\n"
        f" data={('secondary-guest-' + expected)!r}.encode('ascii')\n"
        " view=memoryview(data)\n"
        " while view:\n"
        "  count=os.write(fd,view)\n"
        "  if count<=0: raise OSError('secondary-GID create made no progress')\n"
        "  view=view[count:]\n"
        "finally: os.close(fd)\n"
    )


def verify_profile_workspace_secondary_gid(
        instance, workspace: pathlib.Path, expected: str) -> None:
    """Run the independent GID contract with typed functional/security outcomes."""
    try:
        _verify_profile_workspace_secondary_gid(instance, workspace, expected)
    except (ProfileWorkspaceCoherenceError, ProfileWorkspaceSecurityError,
            ProfileWorkspaceEvidenceInvalid):
        raise
    except OSError as error:
        if error.errno in PROFILE_WORKSPACE_SECURITY_ERRNOS:
            raise ProfileWorkspaceSecurityError(
                f"secondary-GID workspace operation encountered unsafe access ({error.errno})") from error
        raise ProfileWorkspaceCoherenceError(
            f"secondary-GID workspace operation failed ({error.errno})") from error


def _verify_profile_workspace_secondary_gid(
        instance, workspace: pathlib.Path, expected: str) -> None:
    global PROFILE_QUALIFICATION_PHASE
    PROFILE_QUALIFICATION_PHASE = "profile_workspace_secondary_gid_fixture"
    require(os.geteuid() == instance.owner_uid,
            "secondary-GID host editing must run as the enrolled owner")
    host_gid, guest_gid = profile_workspace_secondary_gid(instance.owner_uid)
    directory = workspace / ".profile-secondary-gid"
    directory.mkdir(mode=0o700)
    # These are newly created CI fixtures, not permission repairs to user data.
    os.chown(directory, -1, host_gid)
    directory.chmod(0o2700)
    directory_info = os.lstat(directory)
    if (not stat.S_ISDIR(directory_info.st_mode)
            or directory_info.st_uid != instance.owner_uid
            or directory_info.st_gid != host_gid
            or stat.S_IMODE(directory_info.st_mode) != 0o2700):
        raise ProfileWorkspaceSecurityError(
            "secondary-GID workspace fixture directory has unsafe identity or mode")
    source = directory / "host"
    fd = os.open(source, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        os.fchown(fd, -1, host_gid)
        data = expected.encode("ascii")
        view = memoryview(data)
        while view:
            count = os.write(fd, view)
            if count <= 0:
                raise RuntimeError("secondary-GID fixture write made no progress")
            view = view[count:]
    finally:
        os.close(fd)
    host_before = profile_workspace_host_file_evidence(source)
    guest_before = profile_workspace_guest_file_evidence(
        instance, ".profile-secondary-gid/host",
        phase="profile_guest_workspace_secondary_gid_initial_readback")
    profile_workspace_require_file_security(
        "secondary-GID-host-fixture-before-guest-edit", host_before, guest_before,
        owner_uid=instance.owner_uid, owner_gid=host_gid, guest_gid=guest_gid, mode=0o600)
    profile_workspace_emit_coherence_evidence(
        "secondary-GID-host-fixture-before-guest-edit", host_before, guest_before,
        passed=(base64.b64decode(host_before["content_b64"], validate=True)
                == expected.encode("ascii")
                and base64.b64decode(guest_before["content_b64"], validate=True)
                == expected.encode("ascii")),
        initiator_to_cross_view_observation_ns=0)
    original_identity = (host_before["device"], host_before["inode"])
    profile_workspace_exec(
        instance, "python3 -I -c " + shlex.quote(
            profile_workspace_secondary_gid_script(expected, guest_gid)),
        phase="profile_guest_workspace_secondary_gid_write")
    renamed = directory / "renamed"
    created = directory / "guest"
    for path, leaf, contents in (
            (renamed, ".profile-secondary-gid/renamed", expected + "-guest-" + expected),
            (created, ".profile-secondary-gid/guest", "secondary-guest-" + expected)):
        host_evidence = profile_workspace_host_file_evidence(path)
        guest_evidence = profile_workspace_guest_file_evidence(
            instance, leaf, phase="profile_guest_workspace_secondary_gid_postwrite_readback")
        profile_workspace_require_file_security(
            "secondary-GID-guest-write-readback", host_evidence, guest_evidence,
            owner_uid=instance.owner_uid, owner_gid=host_gid,
            guest_gid=guest_gid, mode=0o600)
        if path == renamed and (host_evidence["device"], host_evidence["inode"]) != original_identity:
            raise ProfileWorkspaceSecurityError(
                "secondary-GID guest rename did not preserve the fixture inode")
        expected_contents = contents.encode("ascii")
        profile_workspace_emit_coherence_evidence(
            "secondary-GID-guest-write-readback", host_evidence, guest_evidence,
            passed=(base64.b64decode(host_evidence["content_b64"], validate=True)
                    == expected_contents
                    and base64.b64decode(guest_evidence["content_b64"], validate=True)
                    == expected_contents),
            initiator_to_cross_view_observation_ns=0)
    # Ordinary host owner writes must remain possible after guest create/write.
    fd = os.open(created, os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_CLOEXEC", 0))
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != instance.owner_uid
                or info.st_gid != host_gid or stat.S_IMODE(info.st_mode) != 0o600):
            raise ProfileWorkspaceSecurityError(
                "secondary-GID host edit target has unsafe identity or mode")
        os.write(fd, b"-host-edit")
    finally:
        os.close(fd)
    verify_profile_workspace_secondary_gid_readback(instance, workspace, expected)
    profile_workspace_exec(
        instance, "python3 -I -c " + shlex.quote(
            "import os; os.unlink('/workspace/.profile-secondary-gid/renamed')"),
        phase="profile_guest_workspace_secondary_gid_unlink")
    if renamed.exists():
        raise ProfileWorkspaceCoherenceError(
            "guest unlink was not immediately visible in the host workspace")
    directory_info = os.lstat(directory)
    if (not stat.S_ISDIR(directory_info.st_mode)
            or directory_info.st_uid != instance.owner_uid
            or directory_info.st_gid != host_gid
            or stat.S_IMODE(directory_info.st_mode) != 0o2700):
        raise ProfileWorkspaceSecurityError(
            "guest changed the secondary-GID fixture directory identity or mode")
    print("profile_workspace_secondary_gid=PASS owner_owned=true host_edit=true "
          "guest_read_write_create_rename_unlink=true", flush=True)


def verify_profile_workspace_secondary_gid_readback(
        instance, workspace: pathlib.Path, expected: str) -> None:
    global PROFILE_QUALIFICATION_PHASE
    PROFILE_QUALIFICATION_PHASE = "profile_guest_workspace_secondary_gid_readback"
    host_gid, guest_gid = profile_workspace_secondary_gid(instance.owner_uid)
    host = profile_workspace_host_file_evidence(
        workspace / ".profile-secondary-gid/guest")
    guest = profile_workspace_guest_file_evidence(
        instance, ".profile-secondary-gid/guest",
        phase="profile_guest_workspace_secondary_gid_readback")
    profile_workspace_require_file_security(
        "secondary-GID-host-edit-readback", host, guest,
        owner_uid=instance.owner_uid, owner_gid=host_gid,
        guest_gid=guest_gid, mode=0o600)
    expected_bytes = ("secondary-guest-" + expected + "-host-edit").encode("ascii")
    profile_workspace_emit_coherence_evidence(
        "secondary-GID-host-edit-readback", host, guest,
        passed=(base64.b64decode(host["content_b64"], validate=True) == expected_bytes
                and base64.b64decode(guest["content_b64"], validate=True) == expected_bytes),
        initiator_to_cross_view_observation_ns=0)


def verify_profile_workspace_readback(instance, path: pathlib.Path, expected: str) -> None:
    global PROFILE_QUALIFICATION_PHASE
    PROFILE_QUALIFICATION_PHASE = "profile_guest_workspace_readback"
    expected_bytes = ("guest-workspace-" + expected).encode("ascii")
    owner_gid = pwd.getpwuid(instance.owner_uid).pw_gid
    host, guest, passed = profile_workspace_fixture_evidence(
        instance, path, phase="profile_guest_workspace_readback",
        operation="workspace-file-after-vm-restart", expected=expected_bytes,
        owner_uid=instance.owner_uid, owner_gid=owner_gid, mode=0o600)
    profile_workspace_emit_coherence_evidence(
        "workspace-file-after-vm-restart", host, guest,
        passed=passed,
        initiator_to_cross_view_observation_ns=0)


def create_profile_workspace_persistence_marker(
        instance, workspace: pathlib.Path, token: str) -> pathlib.Path:
    """Create the independent persistence fixture and prove host visibility before stop."""
    if re.fullmatch(r"[a-f0-9]{32}", token) is None:
        raise ProfileWorkspaceEvidenceInvalid("workspace persistence token is invalid")
    path = workspace / ".profile-persistence-fixture"
    payload = ("guest-workspace-" + token).encode("ascii")
    script = (
        "import os\n"
        "p='/workspace/.profile-persistence-fixture'\n"
        "fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)\n"
        f"data={payload!r}\n"
        "assert os.write(fd,data)==len(data)\n"
        "os.fsync(fd)\n"
        "os.close(fd)\n"
    )
    started = time.monotonic_ns()
    profile_workspace_exec(
        instance, "python3 -I -c " + shlex.quote(script),
        phase="profile_workspace_persistence_create")
    host, guest, passed = profile_workspace_fixture_evidence(
        instance, path, phase="profile_workspace_persistence_pre_restart_readback",
        operation="guest-created-workspace-persistence-before-restart", expected=payload,
        owner_uid=instance.owner_uid, owner_gid=pwd.getpwuid(instance.owner_uid).pw_gid,
        mode=0o600)
    print("profile_workspace_persistence_evidence=" + json.dumps({
        "phase": "before-restart", "result": "PASS" if passed else "FAIL",
        "initiator_to_cross_view_observation_ns": max(
            0, time.monotonic_ns() - started),
        "host": host, "guest": guest,
    }, sort_keys=True, separators=(",", ":")), flush=True)
    if not passed:
        raise ProfileWorkspaceCoherenceError(
            "guest-created workspace persistence marker was not immediately visible on host")
    return path


def new_profile_disk_persistence_marker(*, purpose: str) -> tuple[str, str]:
    """Allocate exact marker identity before any guest-side creation can partially fail."""
    if re.fullmatch(r"[a-z][a-z0-9-]{0,31}", purpose) is None:
        raise RuntimeError("profile disk-persistence marker purpose is invalid")
    marker = f".lm-system-accept-{purpose}-{secrets.token_hex(12)}"
    value = f"{purpose}-{secrets.token_hex(12)}"
    return marker, value


def create_profile_disk_persistence_marker(
        instance, marker: str, value: str, *, phase: str) -> None:
    """Create one pre-registered marker on the selected guest disk."""
    profile_guest_exec(
        instance, SYSTEM_ACCEPTANCE._guest_persistence_marker_command(
            "create", marker, value), phase=phase)


def cleanup_profile_disk_persistence_marker(
        instance, marker: str, value: str) -> bytes:
    """Use the public bounded route without replacing the primary failure phase."""
    command = SYSTEM_ACCEPTANCE._guest_persistence_marker_command(
        "remove-if-present", marker, value)
    return _public_profile_guest_exec(instance, command, timeout=45)


def profile_workspace_export_absence_command(filename: str) -> str:
    """Probe one safe leaf under /workspace without allowing path traversal."""
    filename = profile_workspace_fixture_name(filename)
    script = (
        "import os\n"
        f"path='/workspace/{filename}'\n"
        "try:\n"
        " fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)\n"
        "except FileNotFoundError:\n"
        " pass\n"
        "else:\n"
        " os.close(fd)\n"
        " raise SystemExit('old workspace export is visible')\n"
    )
    return "python3 -I -c " + shlex.quote(script)


def profile_workspace_directory_identity(path: pathlib.Path, owner_uid: int
                                         ) -> tuple[int, int, int, int, int]:
    """Capture the exact private directory identity used by assignment fixtures."""
    info = os.lstat(path)
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != owner_uid or stat.S_IMODE(info.st_mode) != 0o700):
        raise ProfileWorkspaceSecurityError(
            "workspace reassignment fixture directory has unsafe identity or mode")
    return (info.st_dev, info.st_ino, info.st_uid, info.st_gid,
            stat.S_IMODE(info.st_mode))


def profile_vm_disk_identity(instance) -> tuple[int, int, int, int, int]:
    """Return the protected disk identity and ownership that must survive reassignment."""
    info = SINGLETON_CI.protected_path_lstat(instance.disk)
    require(info is not None and stat.S_ISREG(info["mode"])
            and info["uid"] == instance.vm_uid and info["gid"] == instance.vm_gid
            and stat.S_IMODE(info["mode"]) == 0o600 and info["nlink"] == 1,
            "profile disk identity is unavailable or unsafe")
    return (info["device"], info["inode"], info["uid"], info["gid"],
            stat.S_IMODE(info["mode"]))


def qualify_public_workspace_reassignment(
        instance, peer_instance, workspace_a: pathlib.Path, workspace_b: pathlib.Path,
        workspace_denied: pathlib.Path, workspace_a_token: str,
        persistence_marker: str, persistence_value: str, env: dict[str, str],
        run_sha: str):
    """Exercise stopped A→B reassignment and retained assignment through public CLI routes."""
    global PROFILE_QUALIFICATION_PHASE
    require(instance.workspace_path == workspace_a,
            "primary profile is not currently assigned to workspace A")
    owner_gid = pwd.getpwuid(instance.owner_uid).pw_gid
    sentinel_bytes = workspace_a_token.encode("ascii")
    # This sentinel is independent of the mutable coherence and restart fixtures.
    sentinel, sentinel_host, sentinel_guest, sentinel_ok = prepare_profile_workspace_fixture(
        instance, workspace_a, PROFILE_REASSIGNMENT_SENTINEL, sentinel_bytes,
        phase="profile_workspace_reassignment_sentinel_initial",
        operation="reassignment-sentinel-initial-guest-visibility",
        owner_uid=instance.owner_uid, owner_gid=owner_gid, mode=0o600)
    require(sentinel_ok and sentinel_guest is not None,
            "workspace A reassignment sentinel was not initially visible in the guest")
    sentinel_host_identity = (sentinel_host["device"], sentinel_host["inode"])
    sentinel_guest_identity = (sentinel_guest["device"], sentinel_guest["inode"])
    sentinel_check = (workspace_a / PROFILE_REASSIGNMENT_SENTINEL)
    require(not (workspace_b / PROFILE_REASSIGNMENT_SENTINEL).exists()
            and not (workspace_b / ".profile-coherence-fixture").exists(),
            "workspace B is not a fresh independent fixture")
    require(not any(workspace_denied.iterdir()),
            "active-reassignment denial fixture is not empty")
    denied_identity = profile_workspace_directory_identity(
        workspace_denied, instance.owner_uid)
    reassigned_directory_identity = profile_workspace_directory_identity(
        workspace_b, instance.owner_uid)

    mapping_path = pathlib.Path("/etc/little-mester-vm/profiles") / PROFILE_NAME / "profile.json"
    mapping_identity = SINGLETON_CI.protected_path_lstat(mapping_path)
    require(mapping_identity is not None, "primary profile mapping identity is unavailable")
    mapping_bytes = SINGLETON_CI.protected_file_bytes(mapping_path, limit=1024 * 1024)
    disk_identity = profile_vm_disk_identity(instance)

    def unit_signature(target):
        result = {}
        for unit in (target.vm_unit, target.proxy_unit,
                     target.workspace_unit, target.metrics_unit):
            state = SINGLETON_CI.service_state(unit)
            result[unit] = (state.get("ActiveState"), state.get("MainPID"),
                            state.get("Result"))
        return result

    def require_peer_unchanged(expected, label: str) -> None:
        observed = unit_signature(peer_instance)
        require(observed == expected and all(
            active == "active" and pid is not None and int(pid) > 1
            for active, pid, _result in observed.values()),
            f"{label} changed or stopped the same-SHA peer profile")

    initial_primary = unit_signature(instance)
    initial_peer = unit_signature(peer_instance)
    require(all(active == "active" and pid is not None and int(pid) > 1
                for active, pid, _result in initial_primary.values()),
            "public workspace reassignment requires an active primary profile")
    require_peer_unchanged(initial_peer, "initial profile state")
    initial_boot_id = profile_guest_exec(
        instance, "cat /proc/sys/kernel/random/boot_id",
        phase="profile_workspace_reassignment_initial_boot_id").decode(
            "ascii", errors="strict").strip()
    require(re.fullmatch(
        r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}",
        initial_boot_id) is not None,
        "initial profile guest boot identity is malformed")

    PROFILE_QUALIFICATION_PHASE = "profile_public_workspace_active_reassignment_refusal"
    refused = run([str(REPO / "lab"), "vm", "profile", "up", PROFILE_NAME,
                   "--dir", str(workspace_denied), "--reassign"],
                  timeout=120, check=False, env=env, capture_diagnostics=True,
                  diagnostic_stage=PROFILE_QUALIFICATION_PHASE)
    require(refused.returncode != 0,
            "active public workspace reassignment unexpectedly succeeded")
    mapping, unchanged = load_qualification_instance(
        PROFILE_NAME, instance.owner_uid, instance.runtime_sha)
    require(mapping.get("workspace", {}).get("path") == str(workspace_a)
            and unchanged.workspace_path == workspace_a
            and mapping.get("runtime", {}).get("sha") == instance.runtime_sha,
            "refused active reassignment changed the committed workspace")
    refused_mapping_identity = SINGLETON_CI.protected_path_lstat(mapping_path)
    refused_mapping_bytes = SINGLETON_CI.protected_file_bytes(mapping_path, limit=1024 * 1024)
    require(refused_mapping_identity == mapping_identity and refused_mapping_bytes == mapping_bytes,
            "refused active reassignment changed profile mapping bytes or identity")
    require(unit_signature(unchanged) == initial_primary,
            "refused active reassignment changed the primary service lifecycle")
    require_peer_unchanged(initial_peer, "refused active reassignment")
    require(not any(workspace_denied.iterdir()),
            "refused active reassignment modified its candidate workspace")
    require(profile_workspace_directory_identity(
        workspace_denied, instance.owner_uid) == denied_identity,
        "refused active reassignment changed its candidate directory identity")
    _, _, sentinel_unchanged = profile_workspace_fixture_evidence(
        unchanged, sentinel_check, phase="profile_workspace_reassignment_sentinel_refusal",
        operation="reassignment-sentinel-after-active-refusal", expected=sentinel_bytes,
        owner_uid=instance.owner_uid, owner_gid=owner_gid, mode=0o600,
        expected_host_identity=sentinel_host_identity,
        expected_guest_identity=sentinel_guest_identity)
    require(sentinel_unchanged and profile_vm_disk_identity(unchanged) == disk_identity,
            "refused active reassignment changed sentinel or disk identity")

    PROFILE_QUALIFICATION_PHASE = "profile_public_workspace_down_for_reassignment"
    run([str(REPO / "lab"), "vm", "profile", "down", PROFILE_NAME],
        timeout=90, env=profile_cleanup_env(
            env, PROFILE_NAME, instance.owner_uid, run_sha), capture_diagnostics=True,
        diagnostic_stage=PROFILE_QUALIFICATION_PHASE)
    stopped = unit_signature(unchanged)
    require(all(active in ("inactive", "failed") and pid == "0"
                for active, pid, _result in stopped.values()),
            "public profile down did not stop every primary service before reassignment")
    require_peer_unchanged(initial_peer, "primary profile down")

    PROFILE_QUALIFICATION_PHASE = "profile_public_workspace_reassign_a_to_b"
    run([str(REPO / "lab"), "vm", "profile", "up", PROFILE_NAME,
         "--dir", str(workspace_b), "--reassign"],
        timeout=1050, env=env, capture_diagnostics=True,
        diagnostic_stage=PROFILE_QUALIFICATION_PHASE)
    mapping, reassigned = load_qualification_instance(
        PROFILE_NAME, instance.owner_uid, instance.runtime_sha)
    qualify_profile_subsequent_boot_network_wait(
        reassigned, previous_boot_id=initial_boot_id)
    require(mapping.get("workspace", {}).get("path") == str(workspace_b)
            and reassigned.workspace_path == workspace_b
            and mapping.get("runtime", {}).get("sha") == instance.runtime_sha,
            "public A→B reassignment did not preserve the pinned profile mapping")
    require(profile_workspace_directory_identity(
        workspace_b, instance.owner_uid) == reassigned_directory_identity,
        "public A→B reassignment changed workspace B directory identity")
    verify_profile_workspace_service(
        reassigned, reassigned.owner_uid, workspace_b, allow_proc_inconclusive=True)
    require_peer_unchanged(initial_peer, "public A→B reassignment")
    profile_guest_exec(
        reassigned, profile_workspace_export_absence_command(PROFILE_REASSIGNMENT_SENTINEL),
        phase="profile_guest_workspace_reassignment_export_absence")
    workspace_b_token = "workspace-b-token"
    workspace_b_guest_file = verify_profile_workspace(
        reassigned, workspace_b, workspace_b_token)
    _, _, sentinel_unchanged = profile_workspace_fixture_evidence(
        reassigned, sentinel_check, phase="profile_workspace_reassignment_sentinel_detached",
        operation="reassignment-sentinel-detached-host-readback", expected=sentinel_bytes,
        owner_uid=instance.owner_uid, owner_gid=owner_gid, mode=0o600, guest=False,
        expected_host_identity=sentinel_host_identity)
    require(sentinel_unchanged and profile_vm_disk_identity(reassigned) == disk_identity,
            "public A→B reassignment modified detached workspace A or profile disk identity")
    require(workspace_b_guest_file.read_text(encoding="ascii")
            == "guest-workspace-" + workspace_b_token,
            "guest write after A→B reassignment did not reach workspace B")
    profile_guest_exec(reassigned, SYSTEM_ACCEPTANCE._guest_persistence_marker_command(
        "verify", persistence_marker, persistence_value),
        phase="profile_guest_persistence_reassignment_verify")
    print("profile_public_workspace_reassign=PASS from=A to=B old_export=isolated "
          "disk_persistence=true", flush=True)

    PROFILE_QUALIFICATION_PHASE = "profile_public_workspace_reassign_retained"
    run([str(REPO / "lab"), "vm", "profile", "down", PROFILE_NAME],
        timeout=90, env=profile_cleanup_env(
            env, PROFILE_NAME, reassigned.owner_uid, run_sha), capture_diagnostics=True,
        diagnostic_stage=PROFILE_QUALIFICATION_PHASE)
    stopped = unit_signature(reassigned)
    require(all(active in ("inactive", "failed") and pid == "0"
                for active, pid, _result in stopped.values()),
            "public profile down did not stop every service before retained-assignment start")
    require_peer_unchanged(initial_peer, "primary profile down after reassignment")
    run([str(REPO / "lab"), "vm", "profile", "up", PROFILE_NAME],
        timeout=1050, env=env, capture_diagnostics=True,
        diagnostic_stage=PROFILE_QUALIFICATION_PHASE)
    mapping, retained = load_qualification_instance(
        PROFILE_NAME, instance.owner_uid, instance.runtime_sha)
    require(mapping.get("workspace", {}).get("path") == str(workspace_b)
            and retained.workspace_path == workspace_b
            and mapping.get("runtime", {}).get("sha") == instance.runtime_sha,
            "public up without --dir did not retain workspace B")
    require(profile_workspace_directory_identity(
        workspace_b, instance.owner_uid) == reassigned_directory_identity
        and profile_vm_disk_identity(retained) == disk_identity,
        "retained workspace-B restart changed directory, disk, or pin identity")
    verify_profile_workspace_service(
        retained, retained.owner_uid, workspace_b, allow_proc_inconclusive=True)
    profile_guest_exec(
        retained, profile_workspace_export_absence_command(PROFILE_REASSIGNMENT_SENTINEL),
        phase="profile_guest_workspace_reassignment_retained_export_absence")
    verify_profile_workspace_readback(
        retained, workspace_b_guest_file, workspace_b_token)
    profile_guest_exec(retained, SYSTEM_ACCEPTANCE._guest_persistence_marker_command(
        "verify", persistence_marker, persistence_value),
        phase="profile_guest_persistence_retained_verify")
    profile_guest_exec(retained, SYSTEM_ACCEPTANCE._guest_persistence_marker_command(
        "remove", persistence_marker, persistence_value),
        phase="profile_guest_persistence_retained_remove")
    _, _, sentinel_unchanged = profile_workspace_fixture_evidence(
        retained, sentinel_check, phase="profile_workspace_reassignment_sentinel_retained",
        operation="reassignment-sentinel-after-retained-restart", expected=sentinel_bytes,
        owner_uid=instance.owner_uid, owner_gid=owner_gid, mode=0o600, guest=False,
        expected_host_identity=sentinel_host_identity)
    require(sentinel_unchanged,
            "retained workspace-B start modified detached workspace A sentinel")
    require_peer_unchanged(initial_peer, "up without --dir after reassignment")
    print("profile_public_workspace_reassign_retained=PASS workspace=B "
          "up_without_dir=true peer_unchanged=true", flush=True)
    return retained


def profile_metrics_identity(instance) -> tuple[str, int]:
    global PROFILE_QUALIFICATION_PHASE
    PROFILE_QUALIFICATION_PHASE = "profile_guest_metrics_identity"
    command = (
        "python3 -I -c 'import json,urllib.request; "
        "r=urllib.request.urlopen(\"http://10.0.2.100:19532/metrics\",timeout=3); "
        "print(json.dumps(json.load(r),separators=(\",\",\":\")))'")
    payload = json.loads(profile_guest_exec(
        instance, command, phase="profile_guest_metrics_identity"))
    require(isinstance(payload.get("run_id"), str)
            and re.fullmatch(r"[0-9a-f]{32}", payload["run_id"]) is not None
            and type(payload.get("sequence")) is int,
            "profile metrics endpoint omitted its isolated process identity")
    return payload["run_id"], payload["sequence"]


def profile_metrics_history(instance) -> list[dict[str, object]]:
    global PROFILE_QUALIFICATION_PHASE
    PROFILE_QUALIFICATION_PHASE = "profile_guest_metrics_history"
    command = (
        "python3 -I -c 'import json,urllib.request; "
        "r=urllib.request.urlopen(\"http://10.0.2.100:19532/history?n=60\",timeout=3); "
        "print(json.dumps(json.load(r),separators=(\",\",\":\")))'")
    history = json.loads(profile_guest_exec(
        instance, command, phase="profile_guest_metrics_history"))
    require(isinstance(history, list) and history
            and all(type(item) is dict for item in history),
            "profile metrics history is empty or malformed")
    return history


def load_qualification_instance(name: str, owner_uid: int, sha: str):
    mapping_path = pathlib.Path("/etc/little-mester-vm/profiles") / name / "profile.json"
    raw = SINGLETON_CI.protected_file_bytes(mapping_path, limit=1024 * 1024)
    core = CONTROL._core()
    try:
        mapping = json.loads(raw)
        instance = core.instance_from_mapping(
            mapping, expected_name=name, expected_owner_uid=owner_uid, require_ready=True)
    except (TypeError, ValueError, core.Refused) as error:
        raise RuntimeError("installed profile mapping cannot derive its qualification instance") from error
    require(mapping.get("runtime", {}).get("sha") == sha,
            "qualification profile mapping differs from the candidate runtime SHA")
    return mapping, instance


def qualify_guest_local_profile_first_boot(owner_uid: int, sha: str,
                                           env: dict[str, str]) -> None:
    """Boot a disposable guest-local profile without any host workspace export."""
    global PROFILE_STARTED
    name = PROFILE_GUEST_LOCAL_NAME
    mapping_path = pathlib.Path("/etc/little-mester-vm/profiles") / name / "profile.json"
    instance = CONTROL._instance(name, owner_uid, sha)
    require(SINGLETON_CI.protected_path_lstat(mapping_path) is None,
            "guest-local qualification profile already exists; preserving it")
    unit_root = pathlib.Path("/etc/systemd/system")
    for unit in (instance.vm_unit, instance.proxy_unit,
                 instance.workspace_unit, instance.metrics_unit):
        require(SINGLETON_CI.protected_path_lstat(unit_root / unit) is None,
                f"guest-local qualification unit already exists; preserving it: {unit}")

    with profile_acceptance_stage(
            "guest_local_first_boot",
            reason=("guest-local profile completed first boot and guest workspace I/O "
                    "without a host export")):
        install_result = timed_run(
            Stage.PROFILE_INSTALL,
            [str(REPO / "lab"), "vm", "profile", "install", name,
             "--workspace", "guest-local"],
            timeout=600, env=env, capture_diagnostics=True)
        mapping, instance = load_qualification_instance(name, owner_uid, sha)
        record_profile_cleanup_identity(
            name, owner_uid, sha, fresh_install_output=install_result.stdout or "")
        require(mapping.get("workspace") == {"kind": "guest-local"}
                and instance.workspace_mode == "guest-local",
                "guest-local install did not preserve the fixed guest-local mode")
        require(SINGLETON_CI.protected_path_lstat(instance.workspace_dropin) is None,
                "guest-local install created a host workspace export drop-in")
        require(SINGLETON_CI.protected_path_lstat(instance.workspace_socket) is None
                and SINGLETON_CI.protected_path_lstat(
                    pathlib.Path(str(instance.workspace_socket) + ".pid")) is None,
                "guest-local install created host workspace service runtime state")

        PROFILE_STARTED = True
        timed_run(
            Stage.PROFILE_VM_START_READINESS,
            [str(REPO / "lab"), "vm", "profile", "up", name],
            timeout=1050, env=env,
            progress=_profile_startup_progress(instance),
            capture_diagnostics=True)
        mapping, instance = load_qualification_instance(name, owner_uid, sha)
        require(mapping.get("workspace") == {"kind": "guest-local"}
                and instance.workspace_mode == "guest-local",
                "guest-local mode changed during first boot")
        status = run(
            [str(REPO / "lab"), "vm", "profile", "status", name],
            timeout=30, env=env, capture_diagnostics=True)
        require("Workspace: guest-local" in (status.stdout or ""),
                "public profile status did not report guest-local workspace mode")
        workspace_state = SINGLETON_CI.service_state(instance.workspace_unit)
        require(workspace_state.get("ActiveState") in ("inactive", "failed")
                and workspace_state.get("MainPID") == "0",
                "guest-local first boot started a host workspace service")
        require(SINGLETON_CI.protected_path_lstat(instance.workspace_dropin) is None
                and SINGLETON_CI.protected_path_lstat(instance.workspace_socket) is None
                and SINGLETON_CI.protected_path_lstat(
                    pathlib.Path(str(instance.workspace_socket) + ".pid")) is None,
                "guest-local first boot created host workspace export state")

        marker = ".lm-ci-guest-local-" + uuid.uuid4().hex
        token = uuid.uuid4().hex
        guest_workspace = "/home/mester/workspace"
        guest_command = (
            "set -eu; test -d /home/mester/workspace; "
            "test ! -L /home/mester/workspace; "
            + guest_unmounted_path_check(guest_workspace) +
            f"marker={guest_workspace}/{marker}; "
            f"printf '%s' {shlex.quote(token)} > \"$marker\"; "
            f"test \"$(cat \"$marker\")\" = {shlex.quote(token)}; "
            "printf 'guest-local-workspace-write=PASS\\n'")
        output = profile_guest_exec(
            instance, guest_command, phase="guest_local_first_boot_workspace_io", timeout=45)
        require(output.strip() == b"guest-local-workspace-write=PASS",
                "guest-local profile did not complete its guest-disk workspace probe")

        run([str(REPO / "lab"), "vm", "profile", "down", name],
            timeout=90, env=profile_cleanup_env(env, name, owner_uid, sha),
            capture_diagnostics=True)
        for unit in (instance.vm_unit, instance.proxy_unit,
                     instance.workspace_unit, instance.metrics_unit):
            state = SINGLETON_CI.service_state(unit)
            require(state.get("ActiveState") in ("inactive", "failed")
                    and state.get("MainPID") == "0",
                    f"guest-local profile service remained active after shutdown: {unit}")
        for path in (instance.workspace_socket,
                     pathlib.Path(str(instance.workspace_socket) + ".pid"),
                     instance.metrics_socket, instance.qmp_socket,
                     instance.proxy_port_file):
            require(SINGLETON_CI.protected_path_lstat(path) is None,
                    f"guest-local profile runtime evidence remained after shutdown: {path.name}")
        require(SINGLETON_CI.protected_path_lstat(instance.workspace_dropin) is None,
                "guest-local shutdown left a host workspace export drop-in")

        timed_run(
            Stage.PROFILE_VM_START_READINESS,
            [str(REPO / "lab"), "vm", "profile", "up", name],
            timeout=1050, env=env, progress=_profile_startup_progress(instance),
            capture_diagnostics=True)
        persist_command = (
            "set -eu; test -d /home/mester/workspace; "
            "test ! -L /home/mester/workspace; "
            + guest_unmounted_path_check(guest_workspace) +
            f"test \"$(cat /home/mester/workspace/{marker})\" = {shlex.quote(token)}; "
            f"rm -- /home/mester/workspace/{marker}; "
            "printf 'guest-local-workspace-persist=PASS\\n'")
        persisted = profile_guest_exec(
            instance, persist_command,
            phase="guest_local_restart_workspace_persistence", timeout=45)
        require(persisted.strip() == b"guest-local-workspace-persist=PASS",
                "guest-local workspace marker did not persist across profile restart")
        run([str(REPO / "lab"), "vm", "profile", "down", name],
            timeout=90, env=profile_cleanup_env(env, name, owner_uid, sha),
            capture_diagnostics=True)
        PROFILE_STARTED = False
        for unit in (instance.vm_unit, instance.proxy_unit,
                     instance.workspace_unit, instance.metrics_unit):
            state = SINGLETON_CI.service_state(unit)
            require(state.get("ActiveState") in ("inactive", "failed")
                    and state.get("MainPID") == "0",
                    f"guest-local profile service remained active after final shutdown: {unit}")
    print("guest_local_profile_first_boot=PASS workspace=guest-disk "
          "restart_persistence=true host_export=false workspace_service=inactive", flush=True)


def verify_profile_runtime_checkpoint(stage: str, sha: str) -> pathlib.Path:
    """Re-run the owner-side exact installed-tree verifier at lifecycle edges."""
    runtime = OWNER_ACCEPTANCE.verify_install(REPO, sha, CI_INSTALL_PREFIX)
    require(runtime.name == sha,
            "owner-side runtime verification returned a different installed SHA")
    source_sha = os.environ.get("LM_CI_SOURCE_HEAD_SHA", sha)
    require(SHA_RE.fullmatch(source_sha) is not None,
            "source-head provenance is not a full lowercase commit SHA")
    workspace_module = runtime / "lib/vm/system-vm-workspace.py"
    try:
        module_bytes = workspace_module.read_bytes()
    except OSError as error:
        raise RuntimeError("verified workspace runtime module is unavailable") from error
    module_sha256 = hashlib.sha256(module_bytes).hexdigest()
    workspace_instance = CONTROL._instance(PROFILE_NAME, os.getuid(), sha)
    workspace_exec_argv = [
        "/usr/bin/python3", "-B", "-I", str(CONTROL_HELPER),
        "service", "workspace", PROFILE_NAME,
    ]
    print(f"profile_runtime_tree=PASS checkpoint={stage} candidate_sha={sha} "
          f"source_head_sha={source_sha}", flush=True)
    print("profile_workspace_module=PASS "
          f"candidate_sha={sha} source_head_sha={source_sha} "
          f"runtime_sha={sha} path={workspace_module} sha256={module_sha256} "
          f"workspace_unit={workspace_instance.workspace_unit} "
          "workspace_unit_exec_argv="
          f"{json.dumps(workspace_exec_argv, separators=(',', ':'))}",
          flush=True)
    return runtime


def append_profile_runtime_host_recheck(lines: list[str], *, phase: str | None = None) -> None:
    """Record the host-visible tree after workspace prestart refusal, if any."""
    selected_phase = PROFILE_QUALIFICATION_PHASE if phase is None else phase
    if selected_phase not in {
            Stage.PROFILE_WORKSPACE_UNIT_ONLY_START.value,
            Stage.PROFILE_VM_START_READINESS.value}:
        return
    sha = os.environ.get("GITHUB_SHA", "")
    if not SHA_RE.fullmatch(sha):
        lines.append("profile_runtime_host_recheck=unavailable reason=invalid-candidate-sha")
        return
    verifier = """\
import importlib.machinery, importlib.util, pathlib, sys
sys.dont_write_bytecode = True
loader = importlib.machinery.SourceFileLoader("profile_runtime_host_recheck", sys.argv[1])
spec = importlib.util.spec_from_loader(loader.name, loader)
if spec is None or spec.loader is None:
    raise SystemExit("owner verifier could not be loaded")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
try:
    runtime = module.verify_install(pathlib.Path(sys.argv[2]), sys.argv[3],
                                    pathlib.Path(sys.argv[4]))
except Exception as error:
    print(f"{type(error).__name__}: {error}", file=sys.stderr)
    raise SystemExit(1)
print(runtime)
"""
    try:
        result = STAGE_REPORTING.run_process(
            ["/usr/bin/python3", "-I", "-c", verifier,
             str(REPO / "tools/vm-owner-acceptance"), str(REPO), sha,
             str(CI_INSTALL_PREFIX)],
            timeout=15, capture=True, stream=False, output_limit=8192,
            env=OWNER_ACCEPTANCE.clean_env())
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as error:
        lines.append(f"profile_runtime_host_recheck=unavailable error={type(error).__name__}")
        return
    if result.returncode:
        raw_detail = result.stderr or result.stdout
        if isinstance(raw_detail, bytes):
            raw_detail = raw_detail.decode("utf-8", "replace")
        detail = SINGLETON_CI.sanitize_diagnostic_output(raw_detail or "")
        detail = detail.replace("\r", " ").replace("\n", " ")[:2048]
        lines.append(f"profile_runtime_host_recheck=FAIL sha={sha} detail={detail or '[empty]'}")
    else:
        raw_runtime = result.stdout
        if isinstance(raw_runtime, bytes):
            raw_runtime = raw_runtime.decode("utf-8", "replace")
        runtime = SINGLETON_CI.sanitize_diagnostic_output((raw_runtime or "").strip())
        lines.append(f"profile_runtime_host_recheck=PASS sha={sha} path={runtime or '[empty]'}")


def create_workspace_marker(workspace: pathlib.Path, *, name: str,
                            owner_uid: int) -> tuple[str, str]:
    owner = pwd.getpwuid(owner_uid)
    filename = ".lm-a8-profile-isolation-" + uuid.uuid4().hex
    value = f"{name}:{uuid.uuid4().hex}"
    path = workspace / filename
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(path, flags, 0o600)
    identity = None
    written = 0
    payload = value.encode("ascii")
    try:
        created = os.fstat(fd)
        identity = (created.st_dev, created.st_ino)
        os.fchown(fd, owner_uid, owner.pw_gid)
        os.fchmod(fd, 0o600)
        while written < len(payload):
            count = os.write(fd, payload[written:])
            if count <= 0:
                raise OSError("workspace isolation marker write made no progress")
            written += count
        os.fsync(fd)
        os.close(fd)
        fd = -1
    except BaseException:
        if fd >= 0:
            os.close(fd)
            fd = -1
        # If fixture creation itself fails, remove only the inode just
        # created, with its expected owner/mode and exact written prefix.
        if identity is not None:
            try:
                info = os.lstat(path)
                if (stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
                        and (info.st_dev, info.st_ino) == identity
                        and info.st_uid == owner_uid and info.st_gid == owner.pw_gid
                        and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
                        and info.st_size == written):
                    check_fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
                    try:
                        current = os.fstat(check_fd)
                        content = os.read(check_fd, len(payload) + 1)
                    finally:
                        os.close(check_fd)
                    current_path = os.lstat(path)
                    if ((current.st_dev, current.st_ino) == identity
                            and (current_path.st_dev, current_path.st_ino) == identity
                            and content == payload[:written]
                            and stat.S_ISREG(current_path.st_mode)
                            and current_path.st_uid == owner_uid
                            and current_path.st_gid == owner.pw_gid
                            and stat.S_IMODE(current_path.st_mode) == 0o600
                            and current_path.st_nlink == 1):
                        os.unlink(path)
            except OSError:
                pass
        raise
    finally:
        if fd >= 0:
            os.close(fd)
    return filename, value


def remove_workspace_marker(workspace: pathlib.Path, marker: tuple[str, str],
                            owner_uid: int) -> None:
    owner = pwd.getpwuid(owner_uid)
    path = workspace / marker[0]
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != owner_uid or info.st_gid != owner.pw_gid
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
            or info.st_size != len(marker[1])):
        raise RuntimeError("preserving changed workspace isolation marker")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        current = os.fstat(fd)
        if ((current.st_dev, current.st_ino) != (info.st_dev, info.st_ino)
                or os.read(fd, len(marker[1]) + 1) != marker[1].encode("ascii")):
            raise RuntimeError("preserving changed workspace isolation marker")
    finally:
        os.close(fd)
    current = os.lstat(path)
    if ((current.st_dev, current.st_ino) != (info.st_dev, info.st_ino)
            or not stat.S_ISREG(current.st_mode) or current.st_uid != owner_uid
            or current.st_gid != owner.pw_gid or stat.S_IMODE(current.st_mode) != 0o600
            or current.st_nlink != 1):
        raise RuntimeError("workspace isolation marker changed during cleanup")
    os.unlink(path)


def profile_private_artifacts(instance) -> list[tuple[str, pathlib.Path, str]]:
    """Enumerate only this fixture profile's private files, directories, and sockets."""
    return [
        ("mapping", instance.config_root / "profile.json", "file"),
        ("config_directory", instance.config_root, "directory"),
        ("disk", instance.disk, "file"),
        ("seed", instance.seed, "file"),
        ("host_private_key", instance.host_key, "file"),
        ("host_public_key", pathlib.Path(str(instance.host_key) + ".pub"), "file"),
        ("client_private_key", instance.control_key, "file"),
        ("client_public_key", pathlib.Path(str(instance.control_key) + ".pub"), "file"),
        ("known_hosts", instance.known_hosts, "file"),
        ("qmp_socket", instance.qmp_socket, "socket"),
        ("metrics_history_socket", instance.metrics_socket, "socket"),
        ("proxy_port_file", instance.proxy_port_file, "file"),
        ("workspace_socket", instance.workspace_socket, "socket"),
        ("workspace_directory", instance.workspace_path, "directory"),
    ]


def verify_private_artifacts_exist(instance, *, workspace_only: bool = False) -> list[dict[str, str]]:
    evidence = []
    for label, path, expected_kind in profile_private_artifacts(instance):
        if workspace_only and label in ("qmp_socket", "metrics_history_socket", "proxy_port_file"):
            continue
        if path is None:
            raise RuntimeError(f"profile isolation fixture has no assigned {label}")
        info = SINGLETON_CI.protected_path_lstat(path)
        require(info is not None, f"profile isolation fixture is missing {label}")
        observed_kind = ("socket" if stat.S_ISSOCK(info["mode"]) else
                         "directory" if stat.S_ISDIR(info["mode"]) else
                         "file" if stat.S_ISREG(info["mode"]) else "other")
        require(observed_kind == expected_kind,
                f"profile isolation artifact type differs for {label}")
        evidence.append({"label": label, "kind": expected_kind})
    return evidence


_PROFILE_NAMESPACE_PROBE = r'''import ctypes,errno,hashlib,json,os,socket,stat,sys
pid=int(sys.argv[1]); uid=int(sys.argv[2]); gid=int(sys.argv[3])
request=json.loads(sys.argv[4])
if (not 1 < pid < 2**31 or not 1 <= uid < 2**32 or not 1 <= gid < 2**32
        or type(request) is not dict
        or set(request) != {"targets", "workspace_marker", "shared_runtime"}
        or type(request["targets"]) is not list):
 raise SystemExit("invalid fixed profile namespace probe input")
status={}
for line in open(f"/proc/{pid}/status", encoding="ascii"):
 if ":" in line:
  key,value=line.split(":",1); status[key]=value.split()
if ("Uid" not in status or len(status["Uid"]) < 2 or int(status["Uid"][1]) != uid
        or "Gid" not in status or len(status["Gid"]) < 2 or int(status["Gid"][1]) != gid):
 raise SystemExit("target service process identity changed")
groups=[int(value) for value in status.get("Groups", [])]
if len(groups)>128 or any(not 0 <= group < 2**32 for group in groups):
 raise SystemExit("target service supplementary groups are invalid")
root_fd=os.open(f"/proc/{pid}/root", os.O_PATH|os.O_DIRECTORY|os.O_CLOEXEC)
root_info=os.fstat(root_fd)
if not stat.S_ISDIR(root_info.st_mode):
 raise SystemExit("target process root is not a directory")
workspace_namespace=len(sys.argv)>5 and sys.argv[5]=="workspace"
if workspace_namespace:
 libc=ctypes.CDLL(None,use_errno=True)
 user_fd=os.open(f"/proc/{pid}/ns/user",os.O_RDONLY|os.O_CLOEXEC)
 mount_fd=os.open(f"/proc/{pid}/ns/mnt",os.O_RDONLY|os.O_CLOEXEC)
 for fd in (user_fd,mount_fd):
  if libc.setns(fd,0)!=0: raise SystemExit("cannot enter actual workspace namespace")
  os.close(fd)
 os.setgroups([]); os.setresgid(0,0,0); os.setresuid(0,0,0)
 fds=[int(value) for value in os.listdir("/proc/self/fd")]
 os.fchdir(root_fd); os.chroot("."); os.chdir("/")
 for fd in fds:
  if fd not in (0,1,2,root_fd):
   try: os.close(fd)
   except OSError as error:
    if error.errno!=errno.EBADF: raise
else:
 os.setgroups(groups); os.setgid(gid); os.setuid(uid)
def relative(value):
 if (not isinstance(value,str) or not value.startswith("/") or "\0" in value
        or ".." in value.split("/") or len(os.fsencode(value))>400):
  raise SystemExit("unsafe fixed profile artifact path")
 return value.lstrip("/")
denied=[]
for row in request["targets"]:
 if type(row) is not dict or set(row)!={"label","path","kind"}:
  raise SystemExit("malformed fixed profile artifact probe")
 label=row["label"]; path=relative(row["path"]); kind=row["kind"]
 try:
  if kind=="socket":
   client=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
   try:
    client.settimeout(1)
    client.connect(path if workspace_namespace else f"/proc/self/fd/{root_fd}/{path}")
   finally: client.close()
  elif kind=="directory":
   fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=root_fd)
   try: os.listdir(fd)
   finally: os.close(fd)
  elif kind=="file":
   fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=root_fd)
   try: os.read(fd,1)
   finally: os.close(fd)
  else: raise SystemExit("unknown fixed profile artifact kind")
 except OSError as error:
  if error.errno not in (errno.EACCES,errno.EPERM,errno.ENOENT,errno.ENOTDIR):
   raise SystemExit("artifact probe did not fail with an access denial")
 else:
  raise SystemExit("cross-profile private artifact was accessible")
 denied.append(label)
shared=request["shared_runtime"]
shared_runtime=None
if shared is not None:
 if type(shared) is not dict or set(shared)!={"path","sha256"}:
  raise SystemExit("malformed immutable shared-runtime probe")
 shared_path=relative(shared["path"])
 expected_digest=shared["sha256"]
 if (not isinstance(expected_digest,str) or len(expected_digest)!=64
        or any(character not in "0123456789abcdef" for character in expected_digest)):
  raise SystemExit("invalid immutable shared-runtime digest")
 fd=os.open(shared_path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=root_fd)
 try:
  info=os.fstat(fd)
  digest=hashlib.sha256()
  content=bytearray()
  while len(content)<=1048576:
   chunk=os.read(fd,min(65536,1048577-len(content)))
   if not chunk: break
   content.extend(chunk); digest.update(chunk)
 finally: os.close(fd)
 if (not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_gid!=0
        or stat.S_IMODE(info.st_mode)!=0o444 or info.st_nlink!=1
        or len(content)>1048576 or digest.hexdigest()!=expected_digest):
  raise SystemExit("shared immutable runtime manifest identity or bytes differ")
 try:
  fd=os.open(shared_path,os.O_WRONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=root_fd)
 except OSError as error:
  if error.errno not in (errno.EACCES,errno.EPERM,errno.EROFS):
   raise SystemExit("shared runtime write probe did not fail read-only")
 else:
  os.close(fd)
  raise SystemExit("shared immutable runtime manifest is writable")
 shared_runtime="read-only"
marker=request["workspace_marker"]
if marker is not None:
 if type(marker) is not dict or set(marker)!={"path","value"}:
  raise SystemExit("malformed workspace marker probe")
 marker_path=relative(marker["path"])
 fd=os.open(marker_path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=root_fd)
 try: observed=os.read(fd,256).decode("ascii")
 finally: os.close(fd)
 if observed != marker["value"]:
  raise SystemExit("workspace service cannot read only its assigned marker")
print(json.dumps({"denied":denied,"workspace_marker":"own-only" if marker else None,
                  "shared_runtime":shared_runtime},
                 sort_keys=True,separators=(",",":")))
'''


def probe_service_namespace(instance, role: str, target_instance,
                            *, workspace_marker: tuple[str, str] | None = None,
                            peer_pid: int | None = None,
                            shared_runtime: tuple[pathlib.Path, str] | None = None,
                            workspace_only: bool = False) -> str | None:
    role_units = {"vm": instance.vm_unit, "metrics": instance.metrics_unit,
                  "proxy": instance.proxy_unit, "workspace": instance.workspace_unit}
    require(role in role_units, "unknown profile namespace probe role")
    state = SINGLETON_CI.service_state(role_units[role])
    pid = int(state.get("MainPID", "0"))
    require(state.get("ActiveState") == "active" and pid > 1,
            f"profile {role} unit is not active for cross-profile isolation probe")
    if role == "proxy":
        service = pwd.getpwnam(instance.proxy_user)
    elif role == "workspace":
        service = pwd.getpwnam(instance.workspace_user)
    else:
        service = pwd.getpwnam(instance.vm_user)
    targets = [{"label": label, "path": str(path), "kind": kind}
               for label, path, kind in profile_private_artifacts(target_instance)
               if not workspace_only or label not in ("qmp_socket", "metrics_history_socket", "proxy_port_file")]
    marker = (None if workspace_marker is None else
              {"path": "/" + workspace_marker[0],
               "value": workspace_marker[1]})
    runtime = (None if shared_runtime is None else
               {"path": str(shared_runtime[0]), "sha256": shared_runtime[1]})
    payload = json.dumps({"targets": targets, "workspace_marker": marker,
                          "shared_runtime": runtime},
                         sort_keys=True, separators=(",", ":"))
    peer_check_context = (
        profile_acceptance_stage("peer_resource_check", report_timing=False)
        if "peer_resource_check" not in PROFILE_SUMMARY_STAGES else contextlib.nullcontext())
    with peer_check_context:
        result = run(["/usr/bin/sudo", "-n", "/usr/bin/python3", "-I", "-c",
                      _PROFILE_NAMESPACE_PROBE, str(pid), str(service.pw_uid),
                       str(service.pw_gid), payload, role], timeout=20,
                      capture_diagnostics=True)
        try:
            evidence = json.loads(result.stdout)
        except (TypeError, json.JSONDecodeError) as error:
            raise RuntimeError(
                f"profile {role} namespace probe evidence is malformed") from error
        require(type(evidence) is dict
                and evidence.get("denied") == [row["label"] for row in targets]
                and evidence.get("workspace_marker") == ("own-only" if marker else None)
                and evidence.get("shared_runtime") == ("read-only" if runtime else None),
                f"profile {role} namespace did not deny all peer-private artifacts")
    if workspace_marker is not None:
        require(role == "workspace" and peer_pid is not None and peer_pid > 1,
                "same-owner process probe requires the live workspace service")
        runtime_executable = CONTROL.PROFILE_VIRTIOFS_ROOT / "usr/bin/virtiofsd"
        runtime_executable_info = SINGLETON_CI.protected_path_lstat(runtime_executable)
        require(runtime_executable_info is not None
                and stat.S_ISREG(runtime_executable_info["mode"]),
                "pinned runtime executable identity is unavailable for proc confinement probe")
        host_witness_info = SINGLETON_CI.protected_path_lstat(PROFILE_HOST_ROOT_WITNESS)
        require(host_witness_info is not None
                and stat.S_ISREG(host_witness_info["mode"]),
                "host-root witness identity is unavailable for proc confinement probe")
        control_witnesses: list[list[int]] = []
        for path in PROFILE_PROC_WRITE_CONTROLS:
            info = SINGLETON_CI.protected_path_lstat(pathlib.Path("/proc") / path)
            require(info is not None and stat.S_ISREG(info["mode"]),
                    "protected kernel-control witness identity is unavailable")
            control_witnesses.append([int(info["device"]), int(info["inode"])])
        process_started = time.monotonic()
        try:
            process_output = _invoke_profile_observer({
                "operation": "process-namespace",
                "target_pid": pid,
                "peer_pid": peer_pid,
                "runtime_identity": [int(runtime_executable_info["device"]),
                                     int(runtime_executable_info["inode"])],
                "host_identity": [int(host_witness_info["device"]),
                                  int(host_witness_info["inode"])],
                "control_identities": control_witnesses,
            })
        except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as error:
            duration = max(0, round((time.monotonic() - process_started) * 1000))
            record_proc_security("invalid", "process_observer_invocation_failed",
                                 duration_ms=duration)
            raise RuntimeError("same-owner workspace process observer failed") from error
        try:
            process_evidence = json.loads(process_output)
        except (TypeError, json.JSONDecodeError) as error:
            duration = max(0, round((time.monotonic() - process_started) * 1000))
            record_proc_security("invalid", "process_observer_response_malformed",
                                 duration_ms=duration)
            raise RuntimeError("same-owner workspace process evidence is malformed") from error
        duration = max(0, round((time.monotonic() - process_started) * 1000))
        return verify_profile_process_namespace_evidence(
            process_evidence, pid=pid, duration_ms=duration)
    return None


def qualify_cross_profile_isolation(first, second, first_workspace: pathlib.Path,
                                    second_workspace: pathlib.Path,
                                    first_marker: tuple[str, str],
                                    second_marker: tuple[str, str]) -> str:
    require(first.name != second.name and first.vm_uid != second.vm_uid
            and first.proxy_uid != second.proxy_uid
            and first.workspace_uid is not None and second.workspace_uid is not None
            and first.workspace_uid != second.workspace_uid
            and first.runtime_sha == second.runtime_sha,
            "cross-profile fixtures do not have distinct service identities and shared pinned code")
    for instance in (first, second):
        evidence = verify_private_artifacts_exist(instance)
        require(len(evidence) == 14, "cross-profile fixture omitted a private artifact class")
    runtime_manifest = CI_INSTALL_PARENT / first.runtime_sha / "manifest.json"
    runtime_manifest_bytes = SINGLETON_CI.protected_file_bytes(
        runtime_manifest, limit=1024 * 1024)
    runtime_manifest_digest = hashlib.sha256(runtime_manifest_bytes).hexdigest()
    proc_checkpoint_unavailable = False
    for source, target, own_workspace, own_marker in (
            (first, second, first_workspace, first_marker),
            (second, first, second_workspace, second_marker)):
        require(source.workspace_path == own_workspace,
                "cross-profile workspace mapping differs from its exact fixture")
        for role in ("vm", "metrics", "proxy"):
            probe_service_namespace(
                source, role, target,
                shared_runtime=(runtime_manifest, runtime_manifest_digest))
        peer_workspace_state = SINGLETON_CI.service_state(target.workspace_unit)
        peer_workspace_pid = int(peer_workspace_state.get("MainPID", "0"))
        proc_status = probe_service_namespace(
            source, "workspace", target,
            workspace_marker=(own_marker[0], own_marker[1]),
            peer_pid=peer_workspace_pid)
        proc_checkpoint_unavailable = (proc_checkpoint_unavailable
                                       or proc_status == "unavailable")
    first_identity = profile_metrics_identity(first)
    second_identity = profile_metrics_identity(second)
    require(first_identity[0] != second_identity[0],
            "simultaneously active profile metrics services share a run identity")
    first_history = profile_metrics_history(first)
    second_history = profile_metrics_history(second)
    require(all(row.get("run_id") == first_identity[0] for row in first_history)
            and all(row.get("run_id") == second_identity[0] for row in second_history)
            and first_identity[0] not in {row.get("run_id") for row in second_history}
            and second_identity[0] not in {row.get("run_id") for row in first_history},
            "profile metrics history crossed its private service boundary")
    proc_summary = ("FAIL (typed proc observation unavailable)"
                    if PROFILE_PROC_SECURITY_FAILED or proc_checkpoint_unavailable
                    else "PASS")
    print("profile_cross_isolation=PASS directions=both roles=vm,metrics,proxy,workspace "
          "private_artifacts=14 metrics_history=isolated "
          f"workspace_proc_dependent_probes={proc_summary} same_sha_runtime=read-only",
          flush=True)
    return "unavailable" if proc_checkpoint_unavailable else "accepted"


def cleanup_profile(owner_uid: int, sha: str, *, name: str = PROFILE_NAME, reporter=None,
                    stage: Stage = Stage.PROFILE_FINAL_CLEANUP,
                    expected_identity: dict | None = None,
                    deadline: float | None = None) -> None:
    if expected_identity is None and os.environ.get("GITHUB_ACTIONS") == "true":
        raise RuntimeError("hosted cleanup requires a current-run profile fixture receipt")
    if expected_identity is not None:
        fixture_state = _verify_profile_cleanup_identity(
            name, owner_uid, sha, expected_identity, deadline=deadline)
        if fixture_state is None:
            print(f"profile_cleanup=PASS name={name} already_removed=true")
            return
        if fixture_state in ("removing", "final-unlink"):
            remaining = _profile_cleanup_remaining(deadline, "receipt-bound profile removal")
            result = run_public_cli_approved(
                ["profile", "remove", name],
                timeout=(PROFILE_CLEANUP_SINGLE_COMMAND_LIMIT_SECONDS
                         if remaining is None else min(
                             PROFILE_CLEANUP_SINGLE_COMMAND_LIMIT_SECONDS, remaining)),
                check=False,
                required_confirmation=(
                    f"profile-remove:{name}" if fixture_state == "removing" else None),
                profile_cleanup_identity=expected_identity)
            require(result.returncode == 0,
                    f"receipt-bound profile removal resume returned {result.returncode}")
            require(_verify_profile_cleanup_identity(
                name, owner_uid, sha, expected_identity, deadline=deadline) is None,
                f"receipt-bound profile removal did not finish: {name}")
            print(f"profile_cleanup=PASS name={name} partial_removal_resumed=true")
            return
        require(fixture_state == "ready",
                f"unexpected receipt-bound profile state during cleanup: {name}")
    instance = CONTROL._instance(name, owner_uid, sha)
    unit_root = pathlib.Path("/etc/systemd/system")
    unit_paths = tuple(unit_root / unit for unit in (
        instance.vm_unit, instance.proxy_unit,
        instance.workspace_unit, instance.metrics_unit))
    observed_units = SINGLETON_CI.protected_paths_lstat(
        unit_paths,
        timeout=min(10, _profile_cleanup_remaining(
            deadline, "profile unit preflight") or 10))
    unit_files = {path: observed_units[str(path)] for path in unit_paths}
    for path, info in unit_files.items():
        if info is not None and (not stat.S_ISREG(info["mode"])
                or info["uid"] != 0 or info["gid"] != 0
                or stat.S_IMODE(info["mode"]) != 0o644 or info["nlink"] != 1):
            raise RuntimeError(f"preserving changed profile service unit during cleanup: {path}")
    workspace_pid_file = pathlib.Path(str(instance.workspace_socket) + ".pid")
    runtime_evidence = (instance.workspace_socket, workspace_pid_file,
                        instance.metrics_socket,
                        instance.qmp_socket, instance.proxy_port_file)
    if all(info is None for info in unit_files.values()):
        runtime_info = SINGLETON_CI.protected_paths_lstat(
            runtime_evidence,
            timeout=min(10, _profile_cleanup_remaining(
                deadline, "profile runtime preflight") or 10))
        for path in runtime_evidence:
            require(runtime_info[str(path)] is None,
                    f"profile runtime evidence remains without installed units: {path.name}")
        if expected_identity is not None:
            require(_verify_profile_cleanup_identity(
                name, owner_uid, sha, expected_identity, deadline=deadline) is None,
                f"receipt-bound profile removal is incomplete: {name}")
            print(f"profile_cleanup=PASS name={name} already_removed=true")
            return
        print("profile_cleanup=PASS no_profile_unit=true")
        return
    if any(info is not None for info in unit_files.values()):
        owner = pwd.getpwuid(owner_uid)
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": owner.pw_dir,
               "LANG": "C", "LC_ALL": "C", "TERM": "xterm-256color"}
        if expected_identity is not None:
            env["LM_CI_PROFILE_CLEANUP_IDENTITY"] = profile_cleanup_identity_json(
                expected_identity)
        remaining = _profile_cleanup_remaining(deadline, "profile down")
        result = run([str(REPO / "lab"), "vm", "profile", "down", name],
            timeout=90 if remaining is None else min(90, remaining),
            check=False, env=env, reporter=reporter, stage=stage,
            progress_interval=15 if reporter is not None else 0,
            progress=_profile_shutdown_progress(instance) if reporter is not None else None)
        require(result.returncode == 0,
                f"named profile down returned {result.returncode}; cleanup is not qualified")
    terminal_kwargs = {}
    if expected_identity is not None:
        terminal_kwargs["expected_ports"] = tuple(
            expected_identity["ports"][key] for key in ("ssh", "proxy", "metrics"))
    CONTROL._require_profile_shutdown_terminal(
        instance, deadline=deadline, **terminal_kwargs)
    runtime_after = SINGLETON_CI.protected_paths_lstat(
        runtime_evidence,
        timeout=min(10, _profile_cleanup_remaining(
            deadline, "profile runtime final check") or 10))
    for path in runtime_evidence:
        require(runtime_after[str(path)] is None,
                f"named profile runtime evidence remains after hosted cleanup: {path.name}")
    if expected_identity is not None:
        require(_verify_profile_cleanup_identity(
                    name, owner_uid, sha, expected_identity, deadline=deadline)
                == "ready",
                f"profile cleanup fixture identity changed during shutdown: {name}")
    print("profile_cleanup=PASS stopped=true persistent_profile_state=retained")


def cleanup_registered_profiles(owner_uid: int, sha: str, *, reporter=None,
                                deadline: float | None = None) -> None:
    """Clean only profiles recorded after this hosted run proved their targets absent."""
    if deadline is None:
        deadline = time.monotonic() + PROFILE_CLEANUP_TOTAL_BUDGET_SECONDS
    loaded = _read_profile_cleanup_receipt(required=False)
    if loaded is None:
        print("profile_cleanup=PASS no_current_run_receipt=true; preserving all profiles")
        return
    path, receipt = loaded
    require(receipt["owner_uid"] == owner_uid and receipt["sha"] == sha,
            "profile cleanup receipt belongs to a different owner or candidate")
    failures = []
    for name, identity in receipt["profiles"].items():
        try:
            _profile_cleanup_remaining(deadline, f"cleanup for {name}")
            cleanup_profile(owner_uid, sha, name=name, reporter=reporter,
                            expected_identity=identity, deadline=deadline)
        except BaseException as error:  # noqa: BLE001 - continue only registered exact fixtures
            failures.append((name, error))
    if failures:
        name, error = failures[0]
        raise RuntimeError(
            f"run-owned profile cleanup failed for {name} ({type(error).__name__}); "
            "ownership receipt retained") from error
    current = _read_profile_cleanup_receipt(required=True)
    assert current is not None
    current_path, current_receipt = current
    require(current_path == path and current_receipt == receipt,
            "profile cleanup receipt changed during cleanup")
    _profile_cleanup_remaining(deadline, "receipt retirement")
    try:
        os.unlink(path)
        directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except OSError as error:
        raise RuntimeError("profile cleanup receipt could not be retired safely") from error


def _profile_startup_progress(instance):
    def collect(_elapsed: float) -> dict[str, object]:
        fields: dict[str, object] = {"phase": "systemd-start"}
        for label, unit in (("vm", instance.vm_unit), ("proxy", instance.proxy_unit),
                            ("workspace", instance.workspace_unit),
                            ("metrics", instance.metrics_unit)):
            try:
                state = SINGLETON_CI.service_state(unit, timeout=2)
                fields[f"{label}_state"] = (state.get("ActiveState", "unknown") + "/"
                                             + state.get("SubState", "unknown"))
                if label == "vm":
                    fields["main_pid"] = int(state.get("MainPID", "0"))
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
                fields[f"{label}_state"] = "unavailable"
        return fields

    return collect


def _profile_shutdown_progress(instance):
    def collect(_elapsed: float) -> dict[str, object]:
        fields: dict[str, object] = {"phase": "systemd-stop"}
        for label, unit in (("vm", instance.vm_unit), ("proxy", instance.proxy_unit),
                            ("workspace", instance.workspace_unit),
                            ("metrics", instance.metrics_unit)):
            try:
                state = SINGLETON_CI.service_state(unit, timeout=2)
                fields[f"{label}_state"] = (state.get("ActiveState", "unknown") + "/"
                                             + state.get("SubState", "unknown"))
                if label == "vm":
                    fields["main_pid"] = int(state.get("MainPID", "0"))
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
                fields[f"{label}_state"] = "unavailable"
        return fields

    return collect


@contextlib.contextmanager
def _installed_profile_observer():
    """Run only an exact checked-in observer copy protected from owner writes."""
    source = PROFILE_OBSERVER_SOURCE
    source_info = os.lstat(source)
    if (not stat.S_ISREG(source_info.st_mode) or source_info.st_nlink != 1
            or source_info.st_size > 512 * 1024):
        raise RuntimeError("checked-in profile observer has unsafe source metadata")
    source_bytes = source.read_bytes()
    if len(source_bytes) != source_info.st_size:
        raise RuntimeError("checked-in profile observer changed while it was read")
    source_digest = hashlib.sha256(source_bytes).hexdigest()
    run_directory = os.lstat("/run")
    if (not stat.S_ISDIR(run_directory.st_mode) or run_directory.st_uid != 0
            or run_directory.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
        raise RuntimeError("root-owned observer installation directory is not protected")
    destination = pathlib.Path(
        f"/run/lm-ci-profile-observer-{os.getpid()}-{uuid.uuid4().hex}.py")
    installed = False
    try:
        run(["/usr/bin/sudo", "-n", "/usr/bin/install", "-o", "0", "-g", "0",
             "-m", "0555", "--", str(source), str(destination)],
            timeout=10, capture_diagnostics=True)
        installed = True
        metadata = SINGLETON_CI.bounded_diagnostic_command(
            ["/usr/bin/sudo", "-n", "/usr/bin/stat", "--format=%u:%g:%a:%h:%F",
             "--", str(destination)])
        metadata_rc, metadata_output, metadata_truncated = metadata
        require(not metadata_rc and not metadata_truncated
                and metadata_output.strip() == "0:0:555:1:regular file",
                "privileged profile observer is not a protected root-owned regular file")
        digest_result = SINGLETON_CI.bounded_diagnostic_command(
            ["/usr/bin/sudo", "-n", "/usr/bin/sha256sum", "--", str(destination)])
        digest_rc, digest_output, digest_truncated = digest_result
        require(not digest_rc and not digest_truncated
                and digest_output.split(maxsplit=1)[0] == source_digest,
                "privileged profile observer does not match the checked-in source bytes")
        if source.read_bytes() != source_bytes:
            raise RuntimeError("checked-in profile observer changed during protected installation")
        yield destination
    finally:
        if installed:
            result = SINGLETON_CI.bounded_diagnostic_command(
                ["/usr/bin/sudo", "-n", "/usr/bin/unlink", "--", str(destination)])
            return_code, _output, truncated = result
            require(not return_code and not truncated,
                    "protected temporary profile observer could not be removed")


def _invoke_profile_observer(request: dict[str, object], *, timeout: int = 20) -> str:
    global PROFILE_LAST_COMMAND, PROFILE_LAST_COMMAND_STAGE, PROFILE_LAST_COMMAND_RESULT
    global PROFILE_LAST_COMMAND_SEQUENCE
    payload = json.dumps(request, sort_keys=True, separators=(",", ":")).encode("utf-8")
    require(len(payload) <= 4096, "profile observer request exceeds its fixed bound")
    with _installed_profile_observer() as observer:
        argv = ["/usr/bin/sudo", "-n", "/usr/bin/python3", "-I", str(observer)]
        PROFILE_LAST_COMMAND_SEQUENCE += 1
        PROFILE_LAST_COMMAND = list(argv)
        PROFILE_LAST_COMMAND_STAGE = "profile_process_observer"
        PROFILE_LAST_COMMAND_RESULT = None
        try:
            result = SINGLETON_CI.bounded_diagnostic_command_details(
                argv, input_data=payload, timeout=timeout)
        except BaseException:
            PROFILE_LAST_COMMAND_RESULT = {
                "returncode": None, "timeout_seconds": timeout,
                "timed_out": False, "truncated": False,
                "merged_output": "[runner raised before returning bounded output]",
            }
            raise
    return_code = result["returncode"]
    output = result["output"]
    truncated = result["truncated"]
    timed_out = result["timed_out"]
    PROFILE_LAST_COMMAND_RESULT = {
        "returncode": return_code, "timeout_seconds": timeout,
        "timed_out": timed_out, "truncated": truncated,
        "merged_output": output,
    }
    if return_code or truncated or timed_out:
        detail = SINGLETON_CI.sanitize_diagnostic_output(output)[-1000:]
        raise RuntimeError("fixed profile observer failed "
                           f"(exit={return_code}, timeout={timed_out}, "
                           f"truncated={truncated}): {detail}")
    return output


def profile_workspace_process_evidence(
        instance, workspace_path: pathlib.Path | str | None = None,
        *, unit_name: str | None = None,
        record_proc_status: bool = True) -> dict[str, object]:
    """Read bounded effective-unit and live-process evidence for the workspace service."""
    properties = (
        "Type,NotifyAccess,ActiveState,MainPID,ControlGroup,User,Group,RootDirectory,RootDirectoryStartOnly,"
        "SupplementaryGroups,"
        "ProtectProc,ProcSubset,PrivateDevices,ProtectKernelTunables,NoNewPrivileges,"
        "PrivateUsers,PrivateNetwork,CapabilityBoundingSet,AmbientCapabilities,ProtectKernelModules,"
        "ProtectControlGroups,ProtectHome,ProtectSystem,RestrictSUIDSGID,LockPersonality,"
        "RestrictAddressFamilies,DevicePolicy,DeviceAllow,UMask,ReadWritePaths,BindPaths,"
        "RuntimeDirectory,RuntimeDirectoryMode,"
        "TemporaryFileSystem,BindReadOnlyPaths,ExecStart,ExecStartPost"
    )
    unit_name = unit_name or instance.workspace_unit
    result = SINGLETON_CI.bounded_diagnostic_command(
        ["/usr/bin/systemctl", "show", "--no-pager",
         f"--property={properties}", unit_name])
    return_code, output, truncated = result
    if return_code or truncated:
        detail = SINGLETON_CI.sanitize_diagnostic_output(output)[-1000:]
        raise RuntimeError("effective workspace unit properties are unavailable "
                           f"(exit={return_code}, truncated={truncated}): {detail}")
    unit = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
    pid_text = unit.get("MainPID", "")
    if (unit.get("ActiveState") != "active"
            or re.fullmatch(r"[1-9][0-9]{0,8}", pid_text) is None):
        raise RuntimeError("profile workspace service has no active main process")
    if workspace_path is None:
        try:
            mapping_path = pathlib.Path("/etc/little-mester-vm/profiles") / instance.name / "profile.json"
            mapping = json.loads(SINGLETON_CI.protected_file_bytes(mapping_path, limit=1024 * 1024))
            workspace_path = mapping.get("workspace", {}).get("path")
        except (OSError, RuntimeError, TypeError, json.JSONDecodeError):
            workspace_path = None
    observer_started = time.monotonic()
    try:
        process_output = _invoke_profile_observer({
            "operation": "process-evidence",
            "pid": int(pid_text),
            "cgroup": unit.get("ControlGroup", ""),
            "workspace": str(workspace_path or ""),
        })
    except BaseException:
        if record_proc_status:
            record_proc_security("invalid", "observer_invocation_failed", duration_ms=max(
                0, round((time.monotonic() - observer_started) * 1000)))
        raise
    try:
        process = json.loads(process_output)
    except (TypeError, json.JSONDecodeError) as error:
        if record_proc_status:
            record_proc_security("invalid", "observer_response_malformed", duration_ms=max(
                0, round((time.monotonic() - observer_started) * 1000)))
        raise RuntimeError("live workspace process evidence is malformed") from error
    if type(process) is not dict:
        if record_proc_status:
            record_proc_security("invalid", "observer_response_malformed", duration_ms=max(
                0, round((time.monotonic() - observer_started) * 1000)))
        raise RuntimeError("live workspace process evidence is malformed")
    observer_duration_ms = max(0, round((time.monotonic() - observer_started) * 1000))
    return {"unit": unit, "process": process,
            "proc_observation_duration_ms": observer_duration_ms}


def profile_workspace_socket_evidence(instance) -> dict[str, object]:
    """Capture socket, directory, and daemon pid-file metadata without following links."""
    socket_path = instance.workspace_socket
    paths = {
        "directory": instance.workspace_runtime,
        "socket": socket_path,
        "pid_file": pathlib.Path(str(socket_path) + ".pid"),
    }
    evidence: dict[str, object] = {}
    for label, path in paths.items():
        try:
            info = SINGLETON_CI.protected_path_lstat(path)
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            evidence[label] = {"error": type(error).__name__}
            continue
        if info is None:
            evidence[label] = None
            continue
        mode = info["mode"]
        if stat.S_ISSOCK(mode):
            kind = "socket"
        elif stat.S_ISDIR(mode):
            kind = "directory"
        elif stat.S_ISREG(mode):
            kind = "regular"
        elif stat.S_ISLNK(mode):
            kind = "symlink"
        else:
            kind = "other"
        evidence[label] = {
            "type": kind, "permissions": f"{stat.S_IMODE(mode):04o}",
            "uid": info["uid"], "gid": info["gid"], "nlink": info["nlink"],
            "device": info["device"], "inode": info["inode"], "size": info["size"],
        }
    pid_file = evidence.get("pid_file")
    if isinstance(pid_file, dict) and pid_file.get("type") == "regular":
        try:
            raw = SINGLETON_CI.protected_file_bytes(paths["pid_file"], limit=64)
            value = raw.decode("ascii").strip()
            evidence["pid_file_pid"] = value if re.fullmatch(r"[1-9][0-9]{0,8}", value) else "invalid"
        except (OSError, RuntimeError, UnicodeError, subprocess.SubprocessError) as error:
            evidence["pid_file_read_error"] = type(error).__name__
    return evidence


def verify_profile_workspace_socket_metadata(
        socket_metadata: object, *, owner_uid: int, vm_gid: int, control_gid: int) -> None:
    """Require the production root-controlled runtime directory and assigned socket."""
    if not isinstance(socket_metadata, dict):
        raise TypeError(f"workspace socket metadata is malformed: {socket_metadata}")
    for label, expected_type, expected_uid, expected_gid, expected_mode in (
        ("directory", "directory", 0, control_gid, "0750"),
        ("socket", "socket", owner_uid, vm_gid, "0660"),
    ):
        item = socket_metadata.get(label)
        require(isinstance(item, dict)
                and item.get("type") == expected_type
                and item.get("uid") == expected_uid
                and item.get("gid") == expected_gid
                and item.get("permissions") == expected_mode,
                f"workspace {label} metadata differs from its fixed identity: {item}")


def select_profile_workspace_daemon(
        unit: dict[str, str], processes: dict[str, object],
        workspace_identity: list[int]) -> dict[str, object]:
    """Select the acknowledged native daemon, then verify its assigned root."""
    main_pid = unit.get("MainPID", "")
    main = processes.get("main")
    require(re.fullmatch(r"[1-9][0-9]{0,8}", main_pid) is not None
            and isinstance(main, dict) and str(main.get("pid")) == main_pid,
            "effective workspace MainPID process evidence is unavailable")
    daemons = processes.get("virtiofsd", [])
    require(isinstance(daemons, list), "live virtiofsd process evidence is malformed")
    matches = [process for process in daemons
               if isinstance(process, dict) and str(process.get("pid")) == main_pid]
    require(len(matches) == 1,
            "effective workspace MainPID is not exactly one live virtiofsd process")
    daemon = matches[0]
    require(daemon.get("namespace_pid") == 1,
            "effective workspace virtiofsd MainPID is not namespace PID 1")
    require([daemon.get("root_device"), daemon.get("root_inode")] == workspace_identity,
            "live virtiofsd process root differs from the assigned workspace identity")
    return daemon


def profile_proc_candidate_diagnostic_lines(
        proc: object, *, pid: object) -> list[str]:
    """Render only bounded, fixed-schema observer candidate facts for CI output."""
    if (type(proc) is not dict
            or type(proc.get("status")) is not str
            or proc["status"] not in PROFILE_OBSERVER.PROC_OBSERVATION_STATUSES
            or not isinstance(proc.get("reason"), str)
            or re.fullmatch(r"[a-z0-9_]{1,64}", proc["reason"]) is None
            or type(proc.get("candidate_reports")) is not list
            or len(proc["candidate_reports"]) > PROFILE_OBSERVER.MAX_PROC_CANDIDATE_REPORTS):
        return ["profile_workspace_proc_observation=unavailable reason=invalid-observation"]

    def count(name: str) -> int | None:
        value = proc.get(name)
        return value if type(value) is int and 0 <= value <= 512 else None

    candidate_count = count("candidate_count")
    accepted_descriptors = count("accepted_count")
    unavailable_count = count("observation_error_count")
    violation_count = count("violation_count")
    invalid_count = count("invalid_count")
    observer_omitted = count("candidate_reports_omitted")
    reports = proc["candidate_reports"]
    if any(value is None for value in (
            candidate_count, accepted_descriptors, unavailable_count, violation_count, invalid_count,
            observer_omitted)):
        return ["profile_workspace_proc_observation=unavailable reason=invalid-counts"]

    lines = [
        "profile_workspace_proc_observation="
        f"status={proc['status']} reason={proc['reason']} "
        f"candidate_count={candidate_count} accepted_descriptors={accepted_descriptors} "
        f"observation_errors={unavailable_count} "
        f"violations={violation_count} invalid={invalid_count} "
        f"observer_reports_omitted={observer_omitted}"
    ]
    rendered: list[tuple[bool, int, str]] = []
    malformed_reports = 0
    for report in reports:
        base_fields = {"descriptor", "outcome", "reasons"}
        if (type(report) is not dict
                or set(report) not in (base_fields, base_fields | {"diagnostic"})
                or type(report.get("descriptor")) is not int
                or not 0 <= report["descriptor"] < 2**31
                or type(report.get("outcome")) is not str
                or report["outcome"] not in {
                    "accepted", "unavailable", "rejected", "violation", "invalid"}
                or type(report.get("reasons")) is not list
                or len(report["reasons"]) != 1):
            malformed_reports += 1
            continue
        reason = report["reasons"][0]
        outcome = report["outcome"]
        if (type(reason) is not str
                or PROFILE_OBSERVER.PROC_CANDIDATE_REASON_OUTCOMES.get(reason) != outcome):
            malformed_reports += 1
            continue

        diagnostic = report.get("diagnostic")
        diagnostic_valid = (
            reason == "pid_namespace_unavailable"
            and type(pid) is int
            and type(diagnostic) is dict
            and PROFILE_OBSERVER.proc_pid_namespace_diagnostic_valid(
                diagnostic, descriptor=report["descriptor"])
            and diagnostic.get("target_pid") == pid)
        diagnostic_present = "diagnostic" in report
        if diagnostic_present and not diagnostic_valid:
            malformed_reports += 1
            diagnostic = None
        if reason == "pid_namespace_unavailable" and not diagnostic_valid:
            if not diagnostic_present:
                malformed_reports += 1
            continue

        descriptor = report["descriptor"]
        line = (f"profile_workspace_proc_candidate descriptor={descriptor} "
                f"security_outcome={outcome} reason={reason}")
        priority = outcome in ("unavailable", "violation", "invalid")
        if diagnostic_valid:
            caller = diagnostic["caller"]
            lookup = PROFILE_OBSERVER.PROC_PID_NAMESPACE_LOOKUP_CONTEXTS[caller]
            errno_value, errno_name = (
                WORKSPACE_POLICY.normalize_workspace_diagnostic_errno(diagnostic["errno"]))
            if errno_value is None:
                malformed_reports += 1
                continue

            def identity(values: object) -> str:
                return ("/".join("-" if item is None else str(item) for item in values)
                        if type(values) is list else "unknown")

            dirfd_stat = diagnostic["dirfd_stat"]
            stat_summary = (
                f"{dirfd_stat[0]}:{dirfd_stat[1]}:{dirfd_stat[2]:o}"
                if type(dirfd_stat) is list else "unknown")
            cap_ptrace = diagnostic["observer_cap_sys_ptrace"]
            cap_summary = ("unknown" if cap_ptrace is None else
                           "true" if cap_ptrace else "false")
            line += (
                f" operation={diagnostic['operation']} path={diagnostic['path']}"
                f" caller={caller} target_pid={diagnostic['target_pid']}"
                f" lookup_pid={diagnostic['lookup_pid']} dirfd={diagnostic['dirfd']}"
                f" dirfd_role={lookup} observer_pid={diagnostic['observer_pid']}"
                f" observer_uid={identity(diagnostic['observer_uid'])}"
                f" observer_gid={identity(diagnostic['observer_gid'])}"
                f" observer_cap_sys_ptrace={cap_summary}"
                f" dirfd_stat={stat_summary}"
                f" dirfd_fs_magic={diagnostic['dirfd_fs_magic']}"
                f" dirfd_mount_id={diagnostic['dirfd_mount_id']}"
                f" errno={errno_value}({errno_name})")
            priority = True
        rendered.append((priority, descriptor, line))

    # Include lookup failures and security-significant outcomes first. Descriptors
    # are only numeric identifiers; all free-form observer data is discarded.
    rendered.sort(key=lambda item: (not item[0], item[1]))
    selected = rendered[:PROFILE_PROC_CANDIDATE_DIAGNOSTIC_LIMIT]
    lines.extend(item[2] for item in selected)
    omitted = (observer_omitted + malformed_reports
               + max(0, len(rendered) - len(selected))
               + max(0, candidate_count - len(reports) - observer_omitted))
    if omitted:
        lines.append(f"profile_workspace_proc_candidate_reports_omitted={omitted}")
    return lines


def profile_proc_candidate_diagnostic_lines_from_evidence(
        evidence: object) -> list[str]:
    """Find the selected workspace daemon's candidate result in observer evidence."""
    if type(evidence) is not dict or type(evidence.get("process")) is not dict:
        return []
    process = evidence["process"]
    main = process.get("main")
    daemons = process.get("virtiofsd")
    if (type(main) is not dict or type(main.get("pid")) is not int
            or type(daemons) is not list):
        return []
    selected = [item for item in daemons
                if type(item) is dict and item.get("pid") == main["pid"]]
    if len(selected) != 1 or "proc_exposure" not in selected[0]:
        return []
    return profile_proc_candidate_diagnostic_lines(
        selected[0]["proc_exposure"], pid=main["pid"])


def profile_workspace_process_evidence_for_diagnostic_output(
        evidence: object) -> object:
    """Keep aggregate process evidence, rendering candidate reports separately."""
    if type(evidence) is not dict or type(evidence.get("process")) is not dict:
        return evidence
    projected = dict(evidence)
    process = dict(evidence["process"])
    projected["process"] = process
    daemons = process.get("virtiofsd")
    if type(daemons) is not list:
        return projected
    safe_daemons = []
    for daemon in daemons:
        if type(daemon) is not dict or type(daemon.get("proc_exposure")) is not dict:
            safe_daemons.append(daemon)
            continue
        safe_daemon = dict(daemon)
        proc = dict(daemon["proc_exposure"])
        proc.pop("candidate_reports", None)
        proc.pop("candidate_reports_omitted", None)
        safe_daemon["proc_exposure"] = proc
        safe_daemons.append(safe_daemon)
    process["virtiofsd"] = safe_daemons
    return projected


def verify_profile_workspace_service(
        instance, owner_uid: int, workspace_path: pathlib.Path,
        *, allow_proc_inconclusive: bool = False) -> dict[str, object]:
    global PROFILE_QUALIFICATION_PHASE
    PROFILE_QUALIFICATION_PHASE = "profile_workspace_service_validation"
    unit_name = instance.workspace_unit
    evidence = profile_workspace_process_evidence(
        instance, workspace_path, unit_name=unit_name)
    unit = evidence["unit"]
    processes = evidence["process"]
    require(unit.get("User", "") in ("", "root", "0") and unit.get("Group", "") in ("", "root", "0")
            and unit.get("Type") == "notify" and unit.get("NotifyAccess") == "all",
            "effective workspace unit does not use the finite root notify bootstrap")
    owner_gid = pwd.getpwuid(owner_uid).pw_gid
    require(not unit.get("SupplementaryGroups", "").split() and not unit.get("RootDirectory", ""),
            "workspace unit retains a superseded owner/group/root-directory launcher")
    require(unit.get("ProtectKernelTunables") == "yes"
            and unit.get("ProtectKernelModules") == "yes"
            and unit.get("ProtectControlGroups") == "yes"
            and unit.get("ProtectHome") == "yes"
            and unit.get("ProtectSystem") == "strict"
            and WORKSPACE_POLICY.effective_bind_paths_match(
                unit.get("BindReadOnlyPaths", ""),
                [(CONTROL.PROFILE_VIRTIOFS_ROOT, CONTROL.PROFILE_VIRTIOFS_ROOT)])
            and unit.get("NoNewPrivileges") == "yes"
            and unit.get("RestrictSUIDSGID") == "yes"
            and unit.get("LockPersonality") == "yes"
            and unit.get("RestrictAddressFamilies", "").split() == ["AF_UNIX"]
            and unit.get("DevicePolicy") == "closed"
            and unit.get("DeviceAllow", "").split() == ["/dev/null", "r"]
            and unit.get("UMask") == "0007",
            "workspace unit effective hardening differs from the fixed unit")
    require(unit.get("PrivateUsers") in ("no", "false")
            and unit.get("PrivateNetwork") in ("no", "false")
            and set(unit.get("CapabilityBoundingSet", "").upper().split())
            == EXPECTED_BOOTSTRAP_CAPS
            and not unit.get("AmbientCapabilities", "").split(),
            "workspace bootstrap capability/PrivateUsers policy differs from its renderer")
    require("service workspace " in unit.get("ExecStart", "")
            and "service workspace-socket-ready " in unit.get("ExecStartPost", ""),
            "effective production workspace invocation bypasses its shared bootstrap")
    require("virtiofsd" not in unit.get("ExecStart", ""),
            "effective workspace unit bypasses the shared virtiofsd bootstrap")
    expected_binds = {
        (workspace_path, pathlib.Path("/workspace")),
        (instance.workspace_runtime, pathlib.Path("/run/profile")),
    }
    require(WORKSPACE_POLICY.effective_bind_paths_match(
                unit.get("BindPaths", ""), expected_binds),
            "effective workspace bind sources differ from the verified profile assignment")
    runtime_directory = unit_name.removesuffix(".service") + "-staging"
    expected_read_write_paths = {
        "/workspace", "/run/profile", f"/run/{runtime_directory}",
        str(CONTROL.CODE_LOCK), str(CONTROL.CONTROL_LOCK_ROOT),
    }
    expected_runtime_mode = "0700"
    require(unit.get("RuntimeDirectory", "").split() == [runtime_directory]
            and unit.get("RuntimeDirectoryMode") == expected_runtime_mode
            and set(unit.get("ReadWritePaths", "").split()) == expected_read_write_paths,
            "effective workspace staging/read-write policy differs from its fixed unit")
    workspace_identity = processes.get("workspace_identity")
    require(isinstance(workspace_identity, list) and len(workspace_identity) == 2,
            "assigned workspace identity is unavailable to process qualification")
    daemon = select_profile_workspace_daemon(unit, processes, workspace_identity)
    service = pwd.getpwnam(instance.workspace_user)
    require(daemon.get("effective_uid") == service.pw_uid
            and daemon.get("effective_gid") == service.pw_gid,
            "live virtiofsd effective identity differs from its dedicated service account")
    argv = daemon.get("argv", [])
    require(argv == WORKSPACE_POLICY.build_virtiofsd_argv(),
            "live virtiofsd invocation differs from the shared FD/chroot policy")
    namespaces = daemon.get("namespaces", {})
    require(set(namespaces) == {"user", "mnt", "pid", "net"}
            and all(value != os.readlink(f"/proc/self/ns/{name}")
                    for name, value in namespaces.items()),
            "live virtiofsd did not enter its user, mount, PID, and network namespaces")
    require(daemon.get("pid_namespace_owner_userns") == namespaces.get("user"),
            "PID namespace owner is not the mapped user namespace")
    owner = pwd.getpwuid(owner_uid)
    maps = WORKSPACE_POLICY.workspace_identity_maps(
        service_uid=service.pw_uid, service_gid=service.pw_gid, owner_uid=owner_uid,
        owner_gid=owner_gid, supplementary_gids=os.getgrouplist(owner.pw_name, owner_gid))
    require(daemon.get("uid_map") == maps.uid_map.split()
            and daemon.get("gid_map") == maps.gid_map.split()
            and daemon.get("supplementary_groups") == []
            and daemon.get("no_new_privs") is True,
            "live virtiofsd maps, supplementary groups, or no-new-privileges state differ from policy")
    caps = daemon.get("capabilities", {})
    require(WORKSPACE_POLICY.DAEMON_CAPS == EXPECTED_DAEMON_CAPS,
            "launcher daemon capabilities differ from the independently specified contract")
    expected_caps = sum(1 << cap for cap in EXPECTED_DAEMON_CAPS)
    require(caps.get("CapEff") == caps.get("CapPrm") == expected_caps
            and caps.get("CapAmb") == caps.get("CapInh") == 0
            and caps.get("CapBnd", -1) & ~expected_caps == 0 and daemon.get("seccomp") == "2",
            "live virtiofsd retained setup capabilities or lost required scoped daemon capabilities")
    limits = daemon.get("max_open_files")
    nr_open = int(pathlib.Path("/proc/sys/fs/nr_open").read_text().strip())
    descriptor_target = min(1_000_000, nr_open)
    require(isinstance(limits, list) and len(limits) == 2
            and all(type(value) is int for value in limits)
            and 0 < limits[0] <= limits[1]
            and (limits[0] >= descriptor_target
                 or limits == [limits[1], limits[1]] and limits[1] < descriptor_target),
            f"live virtiofsd descriptor limit is invalid: {limits}; nr_open={nr_open}")
    socket_metadata = profile_workspace_socket_evidence(instance)
    vm_gid = pwd.getpwnam(instance.vm_user).pw_gid
    verify_profile_workspace_socket_metadata(
        socket_metadata, owner_uid=owner_uid, vm_gid=vm_gid,
        control_gid=grp.getgrnam("lm-vm-control").gr_gid)
    pid_file = socket_metadata.get("pid_file")
    require(pid_file is None, "FD-based workspace daemon unexpectedly created a PID sidecar")
    proc_duration = evidence.get("proc_observation_duration_ms", 0)
    if type(proc_duration) is not int or proc_duration < 0:
        proc_duration = 0
    raw_proc = daemon.get("proc_exposure")
    try:
        proc_exposure = verify_profile_workspace_proc_exposure(
            raw_proc, pid=daemon.get("pid"),
            allow_inconclusive=allow_proc_inconclusive)
    except RuntimeError as error:
        status = (error.status if isinstance(error, ProfileProcEvidenceError)
                  else "invalid")
        reason = (raw_proc.get("reason", "observer_evidence_invalid")
                  if type(raw_proc) is dict else "observer_evidence_invalid")
        record_proc_security(status, str(reason), duration_ms=proc_duration)
        for line in profile_proc_candidate_diagnostic_lines(
                raw_proc, pid=daemon.get("pid")):
            print(line, flush=True)
        raise
    proc_status = proc_exposure["status"]
    record_proc_security(
        proc_status, str(proc_exposure.get("reason", "unavailable")),
        duration_ms=proc_duration, check="descriptor")
    if proc_status == "unavailable":
        print("profile_workspace_proc_exposure=FAIL status=unavailable "
              f"reason={proc_exposure['reason']} "
              f"candidate_count={proc_exposure['candidate_count']} "
              f"accepted_descriptors={proc_exposure['accepted_count']} "
              f"observation_errors={proc_exposure['observation_error_count']}", flush=True)
    return {**evidence, "proc_exposure": proc_exposure,
            "socket_metadata": socket_metadata}


def verify_profile_workspace_proc_exposure(
        proc: object, *, pid: object,
        allow_inconclusive: bool = False) -> dict:
    """Reconcile all candidate accounting before considering typed uncertainty."""
    def fail(message: str, status: str = "invalid") -> None:
        raise ProfileProcEvidenceError(message, status=status)

    envelope_fields = {
        "status", "reason", "accepted_count", "rejected_count", "descriptor_views",
        "descriptor_count", "candidate_count", "candidate_reports",
        "candidate_reports_omitted", "observation_error_count", "violation_count",
        "invalid_count", "rejection_counts",
    }
    if (type(proc) is not dict or set(proc) != envelope_fields
            or type(proc.get("status")) is not str
            or proc.get("status") not in PROFILE_OBSERVER.PROC_OBSERVATION_STATUSES
            or type(proc.get("reason")) is not str
            or re.fullmatch(r"[a-z0-9_]{1,64}", proc.get("reason", "")) is None):
        fail("live workspace proc observation is malformed or unclassifiable")
    status = proc["status"]
    count_fields = ("accepted_count", "rejected_count", "candidate_count",
                    "observation_error_count", "violation_count", "invalid_count",
                    "candidate_reports_omitted")
    if any(type(proc.get(field)) is not int or not 0 <= proc[field] <= 512
           for field in count_fields):
        fail("live workspace proc observation counts are malformed")
    views = proc.get("descriptor_views")
    reports = proc.get("candidate_reports")
    rejection_counts = proc.get("rejection_counts")
    if (type(views) is not list or len(views) > PROFILE_OBSERVER.MAX_PROC_ACCEPTED_VIEWS
            or type(reports) is not list
            or len(reports) > PROFILE_OBSERVER.MAX_PROC_CANDIDATE_REPORTS
            or type(rejection_counts) is not dict or len(rejection_counts) > 64):
        fail("live workspace proc candidate attribution is malformed")
    for code, count in rejection_counts.items():
        if (type(code) is not str or type(count) is not int or not 1 <= count <= 512):
            fail("live workspace proc rejection counts are malformed")
    if (proc["candidate_reports_omitted"] != 0
            or len(reports) != proc["candidate_count"]):
        fail("live workspace proc candidate reports are truncated")

    descriptor_count = proc.get("descriptor_count")
    if descriptor_count is not None and (
            type(descriptor_count) is not int or not 0 <= descriptor_count <= 512):
        fail("live workspace proc descriptor count is malformed")

    # Listing-level errors have no descriptor set to attribute. Their typed
    # reason and all aggregate counters must still agree exactly.
    if descriptor_count is None or descriptor_count == 0:
        reason_outcome = PROFILE_OBSERVER.PROC_LISTING_REASON_OUTCOMES.get(proc["reason"])
        expected_count = {
            "accepted_count": 0, "candidate_count": 0, "descriptor_views": [],
            "candidate_reports": [], "candidate_reports_omitted": 0,
            "violation_count": 0,
        }
        if any(proc.get(key) != value for key, value in expected_count.items()):
            fail("proc listing failure contains contradictory candidate data")
        if reason_outcome != status or rejection_counts != {proc["reason"]: 1}:
            fail("proc listing failure reason and status disagree")
        if status == "unavailable":
            consistent = (descriptor_count is None and proc["rejected_count"] == 0
                          and proc["observation_error_count"] == 1
                          and proc["invalid_count"] == 0
                          and proc["reason"] in
                          PROFILE_OBSERVER.PROC_GENUINE_OBSERVATION_UNAVAILABLE_REASONS)
        elif status == "rejected":
            consistent = (descriptor_count == 0 and proc["rejected_count"] == 1
                          and proc["observation_error_count"] == 0
                          and proc["invalid_count"] == 0)
        else:
            consistent = (descriptor_count is None and proc["rejected_count"] == 0
                          and proc["observation_error_count"] == 0
                          and proc["invalid_count"] == 1)
        if not consistent:
            fail("proc listing failure counters are inconsistent")
        if status == "unavailable" and allow_inconclusive:
            return proc
        fail(f"proc listing {status}: {proc['reason']}", status)

    if descriptor_count < 1 or proc["candidate_count"] != descriptor_count:
        fail("live workspace proc descriptor and candidate totals disagree")

    report_outcomes = {key: 0 for key in
                       ("accepted", "rejected", "unavailable", "violation", "invalid")}
    recomputed_rejections: dict[str, int] = {}
    report_descriptors: list[int] = []
    for report in reports:
        base_report_fields = {"descriptor", "outcome", "reasons"}
        if (type(report) is not dict
                or set(report) not in (base_report_fields,
                                       base_report_fields | {"diagnostic"})
                or type(report.get("descriptor")) is not int
                or not 0 <= report["descriptor"] < 2**31
                or type(report.get("outcome")) is not str
                or report.get("outcome") not in report_outcomes
                or type(report.get("reasons")) is not list
                or len(report["reasons"]) != 1):
            fail("live workspace proc candidate attribution is unclassifiable")
        reason = report["reasons"][0]
        if (type(reason) is not str
                or PROFILE_OBSERVER.PROC_CANDIDATE_REASON_OUTCOMES.get(reason)
                != report["outcome"]):
            fail("live workspace proc candidate reason contradicts its outcome")
        has_diagnostic = "diagnostic" in report
        if (reason == "pid_namespace_unavailable") != has_diagnostic:
            fail("PID namespace lookup context is missing or attached to another result")
        if has_diagnostic and not PROFILE_OBSERVER.proc_pid_namespace_diagnostic_valid(
                report["diagnostic"], descriptor=report["descriptor"]):
            fail("PID namespace lookup diagnostic is malformed or misattributed")
        if has_diagnostic and report["diagnostic"]["target_pid"] != pid:
            fail("PID namespace lookup diagnostic targets another observer process")
        report_descriptors.append(report["descriptor"])
        report_outcomes[report["outcome"]] += 1
        if report["outcome"] != "accepted":
            recomputed_rejections[reason] = recomputed_rejections.get(reason, 0) + 1
    # Descriptor numbers are not necessarily contiguous; uniqueness, sorted
    # order, report count, and exact reason totals prove complete accounting.
    if (report_descriptors != sorted(report_descriptors)
            or len(set(report_descriptors)) != descriptor_count
            or rejection_counts != dict(sorted(recomputed_rejections.items()))):
        fail("live workspace proc candidate accounting is incomplete")

    accepted_count = report_outcomes["accepted"]
    if (proc["accepted_count"] != accepted_count
            or proc["rejected_count"] != report_outcomes["rejected"]
            or proc["observation_error_count"] != report_outcomes["unavailable"]
            or proc["violation_count"] != report_outcomes["violation"]
            or proc["invalid_count"] != report_outcomes["invalid"]):
        fail("live workspace proc aggregate counters contradict candidate reports")

    def valid_view(view: object) -> bool:
        view_fields = {
            "filesystem", "process_pid", "process_tgid", "descriptor", "entries",
            "fdinfo_flags", "mount_id", "read_only", "pid_namespace",
            "tgid_chain", "fd_table_snapshot_equivalent",
        }
        tgid_chain = view.get("tgid_chain") if type(view) is dict else None
        def valid_chain(chain: object, tgid: object) -> bool:
            return (
                type(chain) is list
                and 1 <= len(chain) <= PROFILE_OBSERVER.MAX_PID_NAMESPACE_DEPTH
                and all(type(number) is int and 0 < number < 2**31 for number in chain)
                and chain[0] == tgid)
        return (type(view) is dict and set(view) == view_fields
                and view.get("filesystem") == "proc"
                and type(view.get("process_pid")) is int and view.get("process_pid") == pid
                and 1 < view.get("process_pid", 0) < 2**31
                and type(view.get("process_tgid")) is int
                and 0 < view.get("process_tgid", 0) < 2**31
                and type(view.get("descriptor")) is int
                and 0 <= view.get("descriptor", -1) < 2**31
                and type(view.get("entries")) is list
                and all(type(number) is int and 0 <= number < 2**31
                        for number in view.get("entries", []))
                and 1 <= len(view.get("entries", [])) <= PROFILE_OBSERVER.MAX_PROC_FDS
                and view.get("entries") == sorted(set(view.get("entries", [])))
                and view.get("descriptor") in view.get("entries", [])
                and view.get("fd_table_snapshot_equivalent") is True
                and type(view.get("fdinfo_flags")) is int
                and 0 <= view.get("fdinfo_flags", -1) < 2**32
                and view.get("fdinfo_flags") & os.O_PATH != 0
                and type(view.get("pid_namespace")) is int
                and 0 < view.get("pid_namespace", 0) < 2**64
                and valid_chain(tgid_chain, view.get("process_tgid"))
                and type(view.get("mount_id")) is int and view["mount_id"] > 0
                and (type(view.get("read_only")) is bool or view.get("read_only") is None))

    expected_view_descriptors = [
        report["descriptor"] for report in reports if report["outcome"] == "accepted"
    ][:PROFILE_OBSERVER.MAX_PROC_ACCEPTED_VIEWS]
    if ([view.get("descriptor") if type(view) is dict else None for view in views]
            != expected_view_descriptors or any(not valid_view(view) for view in views)):
        fail("live workspace proc descriptor views contradict candidate reports")

    if proc["violation_count"]:
        expected_status, expected_reason = "violation", "observed_candidate_mismatch"
    elif proc["invalid_count"]:
        expected_status, expected_reason = "invalid", "candidate_evidence_invalid"
    elif accepted_count > 1:
        expected_status, expected_reason = "ambiguous", "multiple_qualifying_views"
    elif proc["observation_error_count"]:
        expected_status, expected_reason = "unavailable", "candidate_observation_incomplete"
    elif accepted_count == 1:
        expected_status, expected_reason = "accepted", "qualified"
    else:
        expected_status, expected_reason = "rejected", "no_qualifying_view"
    if (status, proc["reason"]) != (expected_status, expected_reason):
        fail("live workspace proc status contradicts its candidate evidence")
    if status == "accepted":
        return proc
    if status == "unavailable" and allow_inconclusive:
        # Every numeric descriptor was reported and at least one genuine OS
        # observation failure is explicitly present; no conflicting evidence
        # or omitted report can authorize continuation.
        if not any(
                report["outcome"] == "unavailable"
                and report["reasons"][0] in
                PROFILE_OBSERVER.PROC_GENUINE_OBSERVATION_UNAVAILABLE_REASONS
                for report in reports):
            fail("proc unavailable result has no genuine OS observation error")
        return proc
    if status == "unavailable":
        fail("required proc observer result is unavailable/inconclusive", status)
    if status == "rejected":
        fail("proc observer qualification predicate rejected all candidates", status)
    if status == "ambiguous":
        fail("multiple qualifying proc descriptor views were observed", status)
    if status == "violation":
        fail(f"proc observer observed a security mismatch: {proc['reason']}", status)
    fail(f"proc observer evidence is invalid: {proc['reason']}", "invalid")


def verify_profile_process_namespace_evidence(
        evidence: object, *, pid: int, duration_ms: int = 0) -> str:
    """Record a later process-probe outcome and continue only on typed uncertainty."""
    fields = {"proc_observation", "process_probe_status", "process_probe_reason",
              "process_probe"}

    def malformed(reason: str = "process_namespace_evidence_malformed") -> None:
        record_proc_security("invalid", reason, duration_ms=duration_ms)
        raise RuntimeError("same-owner workspace process evidence is malformed")

    if type(evidence) is not dict or set(evidence) != fields:
        malformed()
    probe_status = evidence.get("process_probe_status")
    probe_reason = evidence.get("process_probe_reason")
    probe = evidence.get("process_probe")
    if (type(probe_status) is not str or type(probe_reason) is not str
            or re.fullmatch(r"[a-z0-9_]{1,64}", probe_reason) is None
            or probe_status not in ("not_run", "accepted", "unavailable", "rejected",
                                    "violation", "invalid")):
        malformed()
    if probe_status == "not_run":
        if probe_reason != "not_run" or probe is not None:
            malformed()
    elif probe_status == "accepted":
        if (probe_reason != "qualified" or type(probe) is not dict
                or PROFILE_OBSERVER.PROC_PROCESS_PROBE_REASON_OUTCOMES.get(probe_reason)
                != "accepted"):
            malformed()
    else:
        if (probe is not None
                or PROFILE_OBSERVER.PROC_PROCESS_PROBE_REASON_OUTCOMES.get(probe_reason)
                != probe_status):
            malformed()
        if (probe_status == "unavailable"
                and probe_reason not in
                PROFILE_OBSERVER.PROC_GENUINE_OBSERVATION_UNAVAILABLE_REASONS):
            malformed("process_probe_unavailability_reason_unclassified")

    try:
        proc_observation = verify_profile_workspace_proc_exposure(
            evidence.get("proc_observation"), pid=pid, allow_inconclusive=True)
    except ProfileProcEvidenceError as error:
        raw_reason = (evidence.get("proc_observation", {}).get("reason", error.status)
                      if type(evidence.get("proc_observation")) is dict else error.status)
        record_proc_security(error.status, str(raw_reason), duration_ms=duration_ms)
        raise

    proc_status = proc_observation["status"]
    if proc_status == "unavailable":
        if probe_status != "not_run":
            malformed("process_probe_ran_without_a_qualified_proc_handle")
        record_proc_security("unavailable", str(proc_observation["reason"]),
                             duration_ms=duration_ms)
        return "unavailable"
    if probe_status == "not_run":
        malformed("qualified_proc_handle_has_no_process_probe_result")
    if probe_status == "unavailable":
        record_proc_security("unavailable", probe_reason, duration_ms=duration_ms)
        return "unavailable"
    if probe_status in ("rejected", "violation", "invalid"):
        record_proc_security(probe_status, probe_reason, duration_ms=duration_ms)
        raise RuntimeError(f"workspace process security probe {probe_status}: {probe_reason}")

    expected_probe_fields = {
        "peer_process_hidden", "peer_signal_blocked", "proc_parent_escape_blocked",
        "proc_magic_link_escape_blocked", "proc_write_controls_blocked",
    }
    if set(probe) != expected_probe_fields:
        malformed()
    boolean_reasons = (
        ("peer_process_hidden", "peer_process_not_hidden"),
        ("peer_signal_blocked", "peer_signal_permitted"),
        ("proc_parent_escape_blocked", "proc_parent_escape_exposed"),
        ("proc_magic_link_escape_blocked", "proc_magic_link_escape_exposed"),
    )
    for field, violation_reason in boolean_reasons:
        value = probe.get(field)
        if type(value) is not bool:
            malformed()
        if not value:
            record_proc_security("violation", violation_reason, duration_ms=duration_ms)
            raise RuntimeError(f"workspace process security violation: {violation_reason}")
    controls = probe.get("proc_write_controls_blocked")
    if (type(controls) is not list
            or any(type(item) is not str or item not in PROFILE_PROC_WRITE_CONTROLS
                   for item in controls)
            or len(set(controls)) != len(controls)):
        malformed()
    if controls != list(PROFILE_PROC_WRITE_CONTROLS):
        record_proc_security("violation", "proc_write_control_assertion_failed",
                             duration_ms=duration_ms)
        raise RuntimeError("workspace process security violation: kernel control writable")
    record_proc_security("accepted", "qualified", duration_ms=duration_ms,
                         check="namespace")
    return "accepted"


def prepare_profile_workspace_for_unit_only(instance, workspace: pathlib.Path,
                                            repository: pathlib.Path, *, reassign: bool = False) -> None:
    """Assign the fixture through the installed control code without starting QEMU."""
    script = r'''import contextlib,importlib.machinery,importlib.util,os,pathlib,sys
helper=pathlib.Path(sys.argv[1])
loader=importlib.machinery.SourceFileLoader("hosted_profile_control",str(helper))
spec=importlib.util.spec_from_loader(loader.name,loader)
if spec is None or spec.loader is None: raise SystemExit("fixed profile helper cannot be loaded")
control=importlib.util.module_from_spec(spec); spec.loader.exec_module(control)
name=sys.argv[2]; owner_uid=int(sys.argv[3]); workspace=sys.argv[4]; repository=sys.argv[5]
if sys.argv[6] not in ("true","false"): raise SystemExit("invalid reassign flag")
reassign=sys.argv[6]=="true"
control._require_owner(owner_uid)
with contextlib.ExitStack() as leases:
 leases.callback(os.close,control._take_maintenance_lock(exclusive=False))
 leases.callback(os.close,control._take_profile_catalog_lock(
  exclusive=True,operation="profile workspace-only qualification"))
 leases.callback(os.close,control._take_profile_operation_lock(name))
 core,mapping,instance=control._load_profile(name,owner_uid=owner_uid)
 mapping,instance=control._prepare_profile_workspace(
  core,mapping,instance,workspace_path=workspace,repository=repository,
  unsafe_recurse=False,reassign=reassign)
 control._ensure_runtime_dirs(instance)
 control._cleanup_workspace_socket(instance)
 print("workspace_assignment="+mapping["workspace"]["path"])
'''
    run(["/usr/bin/sudo", "-n", "/usr/bin/python3", "-B", "-I", "-c", script,
         str(CONTROL_HELPER), instance.name, str(instance.owner_uid),
         str(workspace), str(repository), "true" if reassign else "false"], timeout=120, capture_diagnostics=True,
         diagnostic_stage="profile_workspace_unit_only_prepare")


def append_last_command_diagnostics(lines: list[str]) -> None:
    """Preserve bounded argv, result metadata, and captured command output."""
    if PROFILE_LAST_COMMAND is None:
        lines.append("last_command=not-recorded")
    else:
        lines.append("last_command_argv=" + SINGLETON_CI.sanitize_diagnostic_output(
            json.dumps(PROFILE_LAST_COMMAND, separators=(",", ":"))))
        lines.append(f"last_command_stage={PROFILE_LAST_COMMAND_STAGE or '[none]'}")
        result = PROFILE_LAST_COMMAND_RESULT
        if result is None:
            lines.append("last_command_result=unavailable")
        else:
            lines.append("last_command_result=" + json.dumps(
                {key: value for key, value in result.items()
                 if key not in ("stdout", "stderr", "merged_output")},
                sort_keys=True, separators=(",", ":")))
            for stream in ("stdout", "stderr"):
                value = result.get(stream)
                if isinstance(value, str):
                    safe = SINGLETON_CI.sanitize_diagnostic_output(value)
                    lines.append(f"last_command_{stream}_begin")
                    lines.append(safe[-8000:] if safe else "[empty]")
                    lines.append(f"last_command_{stream}_end")
                elif not isinstance(result.get("merged_output"), str):
                    lines.append(f"last_command_{stream}=[streamed to Actions log; not captured]")
            merged_output = result.get("merged_output")
            if isinstance(merged_output, str):
                safe = SINGLETON_CI.sanitize_diagnostic_output(merged_output)
                lines.append("last_command_output_channel=stdout+stderr")
                lines.append("last_command_output_begin")
                lines.append(safe[-8000:] if safe else "[empty]")
                lines.append("last_command_output_end")
            if not isinstance(result.get("stdout"), str) and not isinstance(
                    result.get("stderr"), str) and not isinstance(merged_output, str):
                lines.append("last_command_stdout=[streamed to Actions log; not captured]")
                lines.append("last_command_stderr=[streamed to Actions log; not captured]")


def append_qualification_failure_diagnostics(
        lines: list[str], snapshots: list[dict[str, object]], outcomes: list[str]) -> None:
    """Render each attempt's captured failure state, not later cleanup state."""
    for outcome in outcomes:
        lines.append(_diagnostic_text(outcome, limit=256))
    for index, snapshot in enumerate(snapshots, 1):
        label = _diagnostic_text(snapshot.get("label"), limit=64) or "unknown"
        phase = _diagnostic_text(snapshot.get("phase"), limit=256) or "unavailable"
        unit = snapshot.get("unit")
        if _profile_unit_role(unit) is None:
            unit = "unavailable"
        lines.append(f"--- qualification-failure[{index}] attempt={label} "
                     f"phase={phase} unit={unit} ---")
        lines.append(f"failure_type={_diagnostic_text(snapshot.get('failure_type'), limit=128)}")
        lines.append("failure_message=" + _diagnostic_text(
            snapshot.get("failure_message"), limit=512))
        lines.append(f"failure_unit_selected={unit} failure_phase_selected={phase}")
        argv = snapshot.get("argv")
        if isinstance(argv, list) and all(isinstance(argument, str) for argument in argv):
            lines.append("failure_command_argv=" + SINGLETON_CI.sanitize_diagnostic_output(
                json.dumps(argv, separators=(",", ":"))))
            lines.append(f"failure_command_stage={_diagnostic_text(snapshot.get('stage'), limit=256)}")
        else:
            lines.append("failure_command=not-recorded-for-attempt")
        result = snapshot.get("result")
        if isinstance(result, dict):
            lines.append("failure_command_result=" + json.dumps(
                result, sort_keys=True, separators=(",", ":")))
        else:
            lines.append("failure_command_result=unavailable")
        for stream in ("stdout", "stderr"):
            value = snapshot.get(stream)
            if isinstance(value, str):
                lines.append(f"failure_command_{stream}_begin")
                lines.append(_diagnostic_text(value, limit=8000) or "[empty]")
                lines.append(f"failure_command_{stream}_end")
            elif not isinstance(snapshot.get("merged_output"), str):
                lines.append(f"failure_command_{stream}=not-captured")
        merged_output = snapshot.get("merged_output")
        if isinstance(merged_output, str):
            lines.append("failure_command_output_channel=stdout+stderr")
            lines.append("failure_command_output_begin")
            lines.append(_diagnostic_text(merged_output, limit=8000) or "[empty]")
            lines.append("failure_command_output_end")
        cleanup_result = snapshot.get("cleanup_result")
        if isinstance(cleanup_result, str):
            lines.append(f"candidate_cleanup_result={_diagnostic_text(cleanup_result, limit=32)}")


def append_qualification_failure_unit_diagnostics(
        lines: list[str], snapshots: list[dict[str, object]], properties: str) -> None:
    """Collect unit properties and scoped journal evidence for every failed attempt."""
    for index, snapshot in enumerate(snapshots, 1):
        unit = snapshot.get("unit")
        if _profile_unit_role(unit) is None:
            continue
        label = _diagnostic_text(snapshot.get("label"), limit=64) or "unknown"
        phase = _diagnostic_text(snapshot.get("phase"), limit=256) or "unavailable"
        lines.append(f"--- qualification-failure-unit[{index}] attempt={label} "
                     f"phase={phase} unit={unit} ---")
        command = ["/usr/bin/systemctl", "show", "--no-pager", f"--property={properties}", unit]
        invocation_id = None
        label_prefix = _profile_unit_diagnostic_prefix(unit)
        try:
            return_code, output, truncated = SINGLETON_CI.bounded_diagnostic_command(command)
            invocation_id = profile_unit_invocation_id_from_properties(
                output, unit, returncode=return_code, truncated=truncated)
            main_outcome = profile_unit_main_outcome_summary(
                output, unit, invocation_id, label_prefix=label_prefix,
                returncode=return_code, truncated=truncated)
            outcome_lines = profile_unit_exec_outcome_summaries(
                output, unit, invocation_id,
                label_prefix=label_prefix,
                returncode=return_code, truncated=truncated)
            output = SINGLETON_CI.sanitize_diagnostic_output(
                redact_workspace_identity_properties(output))
            suffix = " truncated=true" if truncated else ""
            lines.append(f"--- failure-unit-properties attempt={label} "
                         f"exit={return_code}{suffix} ---")
            lines.append(output[-8000:] if output else "[no output]")
        except (OSError, subprocess.SubprocessError, ValueError) as error:
            main_outcome = profile_unit_main_outcome_summary(
                "", unit, None, label_prefix=label_prefix, returncode=None)
            outcome_lines = profile_unit_exec_outcome_summaries(
                "", unit, None, label_prefix=label_prefix,
                returncode=None)
            lines.append(f"--- failure-unit-properties attempt={label} "
                         f"unavailable={type(error).__name__} ---")
        lines.append(main_outcome)
        lines.extend(outcome_lines)
        lines.append(f"--- failure-unit-bootstrap-diagnostic attempt={label} "
                     f"phase={phase} unit={unit} ---")
        journal_summary = (
            workspace_unit_journal_diagnostic_summary(unit, invocation_id)
            if PROFILE_WORKSPACE_UNIT_RE.fullmatch(unit) is not None
            else profile_unit_journal_diagnostic_summary(unit, invocation_id))
        lines.extend(journal_summary.splitlines())


def append_pre_profile_diagnostics(lines: list[str]) -> None:
    """Add read-only host systemd evidence before profile units exist."""
    commands = (
        ("systemd-version", ["/usr/bin/systemctl", "--version"]),
        ("systemd-manager-state", ["/usr/bin/systemctl", "is-system-running"]),
        ("apparmor-unprivileged-userns-policy", ["/usr/sbin/sysctl", "-n",
                                                  "kernel.apparmor_restrict_unprivileged_userns"]),
        ("systemd-failed-units", ["/usr/bin/systemctl", "list-units", "--failed",
                                  "--no-pager", "--plain", "--no-legend"]),
    )
    for label, argv in commands:
        _append_captured_command_diagnostic(lines, label, argv)

    lines.append("--- system-journal ---")
    lines.append("state=omitted reason=raw-system-journal-disabled")
    append_kernel_journal_diagnostic(lines)


def kernel_journal_diagnostic_command() -> list[str] | None:
    """Build a fixed, cursor-scoped query; never substitute a whole-boot query."""
    cursor = PROFILE_JOURNAL_CURSOR
    if not cursor:
        return None
    if KERNEL_JOURNAL_CURSOR_RE.fullmatch(cursor) is None:
        return None
    return ["/usr/bin/sudo", "-n", "/usr/bin/journalctl", "--no-pager",
            f"--after-cursor={cursor}", "-k", "-n", str(KERNEL_JOURNAL_LIMIT),
            "--output=json"]


def _kernel_journal_unavailable(reason: str) -> str:
    return f"state=unavailable reason={reason}"


def _kernel_audit_fields(message: str) -> dict[str, str]:
    """Extract only bounded tokens whose values are later checked against allowlists."""
    fields: dict[str, str] = {}
    duplicates: set[str] = set()
    for match in KERNEL_AUDIT_FIELD_RE.finditer(message):
        key = match.group(1)
        value = match.group(3) if match.group(3) is not None else match.group(4)
        if value is None:
            continue
        if key in fields:
            duplicates.add(key)
        else:
            fields[key] = value
    for key in duplicates:
        fields.pop(key, None)
    return fields


def _safe_kernel_audit_event(message: str) -> dict[str, str] | None:
    """Summarize an audit message without returning any untrusted journal text."""
    fields = _kernel_audit_fields(message)
    if fields.get("apparmor") == "DENIED":
        event_class = "apparmor-denied"
    elif fields.get("type") in ("1326", "SECCOMP"):
        event_class = "seccomp"
    elif re.fullmatch(r"[0-9]{1,4}", fields.get("type", "")):
        event_class = "audit-other"
    else:
        return None

    summary = {"event": event_class}
    operation = fields.get("operation")
    if operation in KERNEL_AUDIT_OPERATIONS:
        summary["operation"] = operation
    audit_class = fields.get("class")
    if audit_class in KERNEL_AUDIT_CLASSES:
        summary["class"] = audit_class
    for name in ("requested_mask", "denied_mask"):
        value = fields.get(name)
        if value is not None and KERNEL_AUDIT_MASK_RE.fullmatch(value):
            summary[name] = value
    raw_errno = fields.get("errno")
    if raw_errno is not None and re.fullmatch(r"-?[0-9]{1,5}", raw_errno):
        numeric_errno = int(raw_errno)
        if -4095 <= numeric_errno <= 4095:
            summary["errno"] = str(numeric_errno)
    for name in ("pid", "uid", "gid", "auid"):
        value = fields.get(name)
        if value is not None and re.fullmatch(r"[0-9]{1,10}", value):
            if int(value) <= 2**32 - 1:
                summary[name] = value
    return summary


def summarize_kernel_journal_output(output: str, *, returncode: int = 0,
                                    truncated: bool = False) -> str:
    """Render a strict allowlist summary from bounded journalctl JSON records."""
    if returncode != 0:
        return _kernel_journal_unavailable("journal-command-failed")
    if truncated:
        return _kernel_journal_unavailable("output-truncated")
    if not isinstance(output, str):
        return _kernel_journal_unavailable("invalid-output")
    if len(output.encode("utf-8", "replace")) > KERNEL_JOURNAL_MAX_BYTES:
        return _kernel_journal_unavailable("output-oversized")

    records = output.splitlines()
    if len(records) > KERNEL_JOURNAL_LIMIT:
        return _kernel_journal_unavailable("record-count-exceeded")
    events = []
    malformed = 0
    for record in records:
        if not record:
            continue
        if len(record.encode("utf-8", "replace")) > KERNEL_JOURNAL_MAX_RECORD_BYTES:
            malformed += 1
            continue
        try:
            value = json.loads(record)
        except (json.JSONDecodeError, ValueError, RecursionError):
            malformed += 1
            continue
        if type(value) is not dict or not isinstance(value.get("MESSAGE"), str):
            malformed += 1
            continue
        event = _safe_kernel_audit_event(value["MESSAGE"])
        if event is not None:
            events.append(event)

    lines = [f"state=available records={len(events)} malformed={malformed}"]
    for event in events:
        event_class = event.pop("event")
        details = " ".join(f"{key}={event[key]}" for key in sorted(event))
        lines.append("event=" + event_class + (" " + details if details else ""))
    return "\n".join(lines)


def kernel_journal_diagnostic_summary() -> str:
    command = kernel_journal_diagnostic_command()
    if command is None:
        reason = ("no-qualification-cursor" if not PROFILE_JOURNAL_CURSOR
                  else "invalid-qualification-cursor")
        return _kernel_journal_unavailable(reason)
    try:
        returncode, output, truncated = SINGLETON_CI.bounded_diagnostic_command(command)
    except Exception:
        # Journal access is optional evidence and must not obscure the startup refusal.
        return _kernel_journal_unavailable("journal-command-unavailable")
    try:
        return summarize_kernel_journal_output(
            output, returncode=returncode, truncated=truncated)
    except Exception:
        return _kernel_journal_unavailable("invalid-journal-records")


def append_kernel_journal_diagnostic(lines: list[str]) -> None:
    lines.append("--- kernel-apparmor-audit-since-profile-qualification ---")
    lines.extend(kernel_journal_diagnostic_summary().splitlines())


def workspace_unit_journal_diagnostic_command(
        workspace_unit: str, invocation_id: str | None) -> list[str] | None:
    """Build a fixed current-boot generated-unit query after this qualification's cursor."""
    cursor = PROFILE_JOURNAL_CURSOR
    if (not isinstance(cursor, str) or KERNEL_JOURNAL_CURSOR_RE.fullmatch(cursor) is None
            or not isinstance(workspace_unit, str)
            or PROFILE_WORKSPACE_UNIT_RE.fullmatch(workspace_unit) is None):
        return None
    fields = ("_SYSTEMD_UNIT,_SYSTEMD_INVOCATION_ID,UNIT,INVOCATION_ID,_PID,_COMM,_EXE,"
              "SYSLOG_IDENTIFIER,PRIORITY,_EXIT_STATUS,EXIT_STATUS,MESSAGE")
    return ["/usr/bin/sudo", "-n", "/usr/bin/journalctl", "--no-pager", "--boot=0",
            f"--after-cursor={cursor}", "--unit", workspace_unit, "--output=json",
            f"--output-fields={fields}"]


def profile_unit_invocation_id_from_properties(
        output: str, unit: str, *, returncode: int = 0,
        truncated: bool = False) -> str | None:
    """Read only one generated profile unit's systemd InvocationID property."""
    if (returncode != 0 or truncated or not isinstance(output, str)
            or len(output.encode("utf-8", "replace")) > 256 * 1024
            or _profile_unit_role(unit) is None):
        return None
    current_unit = None
    identifiers = []
    for line in output.splitlines():
        if line.startswith("Id="):
            current_unit = line[3:] if line[3:] == unit else None
        elif line.startswith("InvocationID=") and current_unit == unit:
            identifiers.append(line[len("InvocationID="):])
    if len(identifiers) != 1:
        return None
    invocation_id = identifiers[0]
    if (SYSTEMD_INVOCATION_ID_RE.fullmatch(invocation_id) is None
            or set(invocation_id) == {"0"}):
        return None
    return invocation_id.lower()


def workspace_unit_invocation_id_from_properties(
        output: str, workspace_unit: str, *, returncode: int = 0,
        truncated: bool = False) -> str | None:
    """Read only the generated workspace unit's systemd InvocationID property."""
    if (not isinstance(workspace_unit, str)
            or PROFILE_WORKSPACE_UNIT_RE.fullmatch(workspace_unit) is None):
        return None
    return profile_unit_invocation_id_from_properties(
        output, workspace_unit, returncode=returncode, truncated=truncated)


def redact_workspace_identity_properties(output: str) -> str:
    """Keep unit identity and raw command properties out of printed property output."""
    return "\n".join(
        line for line in output.splitlines()
        if not line.startswith(("Id=", "InvocationID=", "ExecStart=",
                                "ExecStartPost=", "ExecStop=")))


def _workspace_exec_property_outcomes(value: str) -> tuple[list[dict[str, object]] | None, str | None]:
    """Project systemd's command structs to fixed code enums and numeric statuses."""
    if not isinstance(value, str) or len(value) > WORKSPACE_EXEC_PROPERTY_MAX_BYTES:
        return None, "malformed-properties"
    matches = list(re.finditer(r"\{([^{}]*)\}", value))
    if not matches:
        return None, "malformed-properties"
    if len(matches) > WORKSPACE_EXEC_MAX_COMMANDS:
        return None, "too-many-commands"
    remainder = re.sub(r"\{[^{}]*\}", "", value)
    if remainder.strip(" ;,\t\r\n"):
        return None, "malformed-properties"

    outcomes = []
    for match in matches:
        body = match.group(1)
        codes = re.findall(r"(?:^|;)\s*code=([^;\s]+)", body)
        statuses = re.findall(r"(?:^|;)\s*status=([^;\s]+)", body)
        if len(codes) != 1 or len(statuses) != 1:
            return None, "malformed-properties"
        code = "not-run" if codes[0] == "(null)" else codes[0]
        status_match = re.fullmatch(r"([0-9]{1,3})(?:/[A-Z0-9_]{1,40})?", statuses[0])
        if (code not in WORKSPACE_EXEC_CODE_ENUMS or status_match is None
                or int(status_match.group(1)) > 255):
            return None, "malformed-properties"
        outcomes.append({"code": code, "status": str(int(status_match.group(1)))})
    return outcomes, None


def profile_unit_exec_outcome_summaries(
        output: str, unit: str, invocation_id: str | None, *, label_prefix: str,
        returncode: int | None = 0, truncated: bool = False) -> list[str]:
    """Summarize only one generated unit's ExecStart and ExecStartPost results."""
    labels = (("ExecStart", "exec_start"), ("ExecStartPost", "exec_start_post"))
    prefix = (label_prefix if label_prefix in {
        "workspace", "profile_vm", "profile_proxy", "profile_metrics"}
        else "profile_unit")

    def unavailable(reason: str) -> list[str]:
        return [f"{prefix}_{label}_outcome=state=unavailable reason={reason}"
                for _property, label in labels]

    if (_profile_unit_role(unit) is None
            or prefix == "profile_unit"
            or prefix != _profile_unit_diagnostic_prefix(unit)):
        return unavailable("invalid-generated-unit")
    if (invocation_id is not None
            and (not isinstance(invocation_id, str)
                 or SYSTEMD_INVOCATION_ID_RE.fullmatch(invocation_id) is None)):
        return unavailable("invalid-invocation-id")
    if returncode is None:
        return unavailable("property-query-unavailable")
    if returncode != 0:
        return unavailable("property-query-failed")
    if truncated:
        return unavailable("property-output-truncated")
    if (not isinstance(output, str)
            or len(output.encode("utf-8", "replace")) > WORKSPACE_EXEC_PROPERTY_MAX_BYTES):
        return unavailable("malformed-properties")

    stanzas = []
    current = None
    wanted = {"InvocationID", *(property_name for property_name, _label in labels)}
    for line in output.splitlines():
        if line.startswith("Id="):
            current = {"id": line[len("Id="):], "properties": {}}
            if current["id"] == unit:
                stanzas.append(current)
        elif current is not None and current["id"] == unit:
            name, separator, value = line.partition("=")
            if separator and name in wanted:
                current["properties"].setdefault(name, []).append(value)
    if not stanzas:
        return unavailable("unit-properties-unavailable")
    if len(stanzas) != 1:
        return unavailable("ambiguous-unit-properties")

    properties = stanzas[0]["properties"]
    observed = properties.get("InvocationID", [])
    if len(observed) > 1:
        return unavailable("invocation-properties-unavailable")
    if observed:
        if (SYSTEMD_INVOCATION_ID_RE.fullmatch(observed[0]) is None
                or set(observed[0]) == {"0"}):
            return unavailable("invocation-properties-unavailable")
        if invocation_id is not None and observed[0].lower() != invocation_id.lower():
            return unavailable("invocation-mismatch")
    elif invocation_id is not None:
        return unavailable("invocation-properties-unavailable")

    summaries = []
    for property_name, label in labels:
        values = properties.get(property_name, [])
        if not values:
            summaries.append(
                f"{prefix}_{label}_outcome=state=unavailable reason=property-missing")
            continue
        if len(values) != 1:
            summaries.append(
                f"{prefix}_{label}_outcome=state=unavailable reason=duplicate-property")
            continue
        outcomes, reason = _workspace_exec_property_outcomes(values[0])
        if outcomes is None:
            summaries.append(
                f"{prefix}_{label}_outcome=state=unavailable reason={reason}")
            continue
        rendered = " ".join(
            f"outcome[{index}]=code={outcome['code']} status={outcome['status']}"
            for index, outcome in enumerate(outcomes, 1))
        summaries.append(
            f"{prefix}_{label}_outcome=state=available commands={len(outcomes)} {rendered}")
    return summaries


def workspace_unit_exec_outcome_summaries(
        output: str, workspace_unit: str, invocation_id: str | None, *,
        returncode: int | None = 0, truncated: bool = False) -> list[str]:
    """Summarize only this generated workspace unit's execution results."""
    return profile_unit_exec_outcome_summaries(
        output, workspace_unit, invocation_id, label_prefix="workspace",
        returncode=returncode, truncated=truncated)


def profile_unit_main_outcome_summary(
        output: str, unit: str, invocation_id: str | None, *, label_prefix: str,
        returncode: int | None = 0, truncated: bool = False) -> str:
    """Summarize systemd's main Result and exit code/status without command text."""
    prefix = (label_prefix if label_prefix in {
        "workspace", "profile_vm", "profile_proxy", "profile_metrics"}
        else "profile_unit")

    def unavailable(reason: str) -> str:
        return f"{prefix}_unit_outcome=state=unavailable reason={reason}"

    if (_profile_unit_role(unit) is None or prefix == "profile_unit"
            or prefix != _profile_unit_diagnostic_prefix(unit)):
        return unavailable("invalid-generated-unit")
    if invocation_id is None:
        return unavailable("no-invocation-id")
    if (not isinstance(invocation_id, str)
            or SYSTEMD_INVOCATION_ID_RE.fullmatch(invocation_id) is None
            or set(invocation_id) == {"0"}):
        return unavailable("invalid-invocation-id")
    if returncode is None:
        return unavailable("property-query-unavailable")
    if returncode != 0:
        return unavailable("property-query-failed")
    if truncated:
        return unavailable("property-output-truncated")
    if (not isinstance(output, str)
            or len(output.encode("utf-8", "replace"))
            > WORKSPACE_EXEC_PROPERTY_MAX_BYTES):
        return unavailable("malformed-properties")

    stanzas = []
    current = None
    wanted = {"InvocationID", "Result", "ExecMainCode", "ExecMainStatus"}
    for line in output.splitlines():
        if line.startswith("Id="):
            current = {"id": line[3:], "properties": {}}
            if current["id"] == unit:
                stanzas.append(current)
        elif current is not None and current["id"] == unit:
            name, separator, value = line.partition("=")
            if separator and name in wanted:
                current["properties"].setdefault(name, []).append(value)
    if not stanzas:
        return unavailable("unit-properties-unavailable")
    if len(stanzas) != 1:
        return unavailable("ambiguous-unit-properties")
    properties = stanzas[0]["properties"]
    invocation_values = properties.get("InvocationID", [])
    if (len(invocation_values) != 1
            or SYSTEMD_INVOCATION_ID_RE.fullmatch(invocation_values[0]) is None
            or set(invocation_values[0]) == {"0"}
            or invocation_values[0].lower() != invocation_id.lower()):
        return unavailable("invocation-mismatch")

    rendered: dict[str, str] = {}
    for property_name in ("Result", "ExecMainCode", "ExecMainStatus"):
        values = properties.get(property_name, [])
        if len(values) != 1:
            return unavailable("property-missing" if not values else "duplicate-property")
        value = values[0]
        if property_name == "Result":
            if re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", value) is None:
                return unavailable("malformed-properties")
        elif re.fullmatch(r"(?:0|[1-9][0-9]{0,9})", value) is None \
                or int(value) > 2**31 - 1:
            return unavailable("malformed-properties")
        rendered[property_name] = value
    return (f"{prefix}_unit_outcome=state=available "
            f"Result={rendered['Result']} ExecMainCode={rendered['ExecMainCode']} "
            f"ExecMainStatus={rendered['ExecMainStatus']}")


def profile_unit_failed_in_properties(
        output: str, unit: str, *, returncode: int = 0,
        truncated: bool = False) -> bool:
    """Return true only for a uniquely reported failed profile unit."""
    if (returncode != 0 or truncated or _profile_unit_role(unit) is None
            or not isinstance(output, str)
            or len(output.encode("utf-8", "replace")) > WORKSPACE_EXEC_PROPERTY_MAX_BYTES):
        return False
    stanzas = []
    current = None
    for line in output.splitlines():
        if line.startswith("Id="):
            current = {"id": line[3:], "properties": {}}
            if current["id"] == unit:
                stanzas.append(current)
        elif current is not None and current["id"] == unit:
            name, separator, value = line.partition("=")
            if separator and name in ("ActiveState", "Result"):
                current["properties"].setdefault(name, []).append(value)
    if len(stanzas) != 1:
        return False
    properties = stanzas[0]["properties"]
    active = properties.get("ActiveState", [])
    result = properties.get("Result", [])
    if len(active) > 1 or len(result) > 1:
        return False
    return (active == ["failed"]
            or bool(result and result[0] not in ("success", "none")))


def _workspace_json_object_without_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def _workspace_numeric_tokens(value: str, *, maximum: int, count: int = 1) -> str | None:
    if not isinstance(value, str) or len(value) > 128:
        return None
    tokens = value.split()
    if not 1 <= len(tokens) <= count or any(
            re.fullmatch(r"[0-9]{1,20}", token) is None
            or int(token) > maximum for token in tokens):
        return None
    return " ".join(tokens)


def _workspace_mapping_rows(value) -> list[str] | str | None:
    if isinstance(value, str) and value in WORKSPACE_DIAGNOSTIC_ERROR_TOKENS:
        return value
    if type(value) is not list or not 1 <= len(value) <= 68:
        return None
    rows = []
    for row in value:
        if not isinstance(row, str) or len(row) > 128:
            return None
        tokens = row.split()
        if (len(tokens) != 3 or any(re.fullmatch(r"[0-9]{1,10}", token) is None
                                     or int(token) > 2**32 - 1 for token in tokens)):
            return None
        inside, outside, length = map(int, tokens)
        if (length == 0 or inside + length > 2**32
                or outside + length > 2**32):
            return None
        rows.append(f"{inside} {outside} {length}")
    return rows


def _workspace_mount_entries(value):
    if isinstance(value, str) and value in WORKSPACE_DIAGNOSTIC_ERROR_TOKENS:
        return value
    if value == "not-mounted":
        return value
    if type(value) is not list or not 1 <= len(value) <= 2:
        return None
    entries = []
    for entry in value:
        if type(entry) is not dict or set(entry) != {
                "mount_id", "filesystem", "read_only", "propagation"}:
            return None
        mount_id = entry["mount_id"]
        filesystem = entry["filesystem"]
        propagation = entry["propagation"]
        if (not isinstance(mount_id, str)
                or re.fullmatch(r"[1-9][0-9]{0,19}", mount_id) is None
                or int(mount_id) > 2**64 - 1
                or not isinstance(filesystem, str)
                or type(entry["read_only"]) is not bool
                or type(propagation) is not list or len(propagation) > 4
                or any(item not in WORKSPACE_MOUNT_PROPAGATION for item in propagation)
                or len(set(propagation)) != len(propagation)):
            return None
        entries.append({
            "mount_id": mount_id,
            "filesystem": (filesystem if filesystem in WORKSPACE_FILESYSTEMS
                           else "unknown"),
            "read_only": entry["read_only"],
            "propagation": sorted(propagation),
        })
    return entries


def _workspace_kernel_release(value):
    if type(value) is not dict:
        return None
    state = value.get("state")
    if state == "available":
        if (set(value) != {"state", "value"}
                or not isinstance(value["value"], str)
                or WORKSPACE_KERNEL_RELEASE_RE.fullmatch(value["value"]) is None):
            return None
        return {"state": "available", "value": value["value"]}
    if (state == "unavailable" and set(value) == {"state", "reason"}
            and isinstance(value["reason"], str)
            and value["reason"] in WORKSPACE_KERNEL_RELEASE_REASONS):
        return {"state": "unavailable", "reason": value["reason"]}
    return None


def _workspace_proc_mount_tree(value):
    if type(value) is not dict:
        return None
    state = value.get("state")
    if state == "unavailable":
        if (set(value) != {"state", "reason"}
                or not isinstance(value["reason"], str)
                or value["reason"] not in WORKSPACE_PROC_TREE_UNAVAILABLE_REASONS):
            return None
        return {"state": "unavailable", "reason": value["reason"]}
    if state != "available" or set(value) != {
            "state", "selection_complete", "matched_entries", "omitted_entries", "entries"}:
        return None
    if len(json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode("ascii")) \
            > WORKSPACE_PROC_TREE_MAX_BYTES:
        return None

    complete = value["selection_complete"]
    matched = value["matched_entries"]
    omitted = value["omitted_entries"]
    raw_entries = value["entries"]
    if (type(complete) is not bool or type(matched) is not int or type(omitted) is not int
            or not 0 <= matched <= WORKSPACE_PROC_TREE_MAX_MATCHED
            or not 0 <= omitted <= WORKSPACE_PROC_TREE_MAX_MATCHED
            or type(raw_entries) is not list
            or len(raw_entries) > WORKSPACE_PROC_TREE_MAX_ENTRIES
            or matched != len(raw_entries) + omitted
            or complete != (omitted == 0)):
        return None

    normalized_entries = []
    seen_mount_ids = set()
    required_fields = {
        "mount_id", "parent_mount_id", "device", "location", "filesystem",
        "root_is_slash", "read_only", "nosuid", "nodev", "noexec",
        "super_read_only", "propagation",
    }
    for entry in raw_entries:
        if type(entry) is not dict or set(entry) != required_fields:
            return None
        mount_id = entry["mount_id"]
        parent_mount_id = entry["parent_mount_id"]
        device = entry["device"]
        if (not isinstance(mount_id, str)
                or re.fullmatch(r"[0-9]{1,20}", mount_id) is None
                or not isinstance(parent_mount_id, str)
                or re.fullmatch(r"[0-9]{1,20}", parent_mount_id) is None):
            return None
        mount_number = int(mount_id)
        parent_number = int(parent_mount_id)
        if (mount_number == 0 or mount_number > 2**64 - 1
                or parent_number > 2**64 - 1):
            return None
        normalized_mount_id = str(mount_number)
        if normalized_mount_id in seen_mount_ids:
            return None
        seen_mount_ids.add(normalized_mount_id)

        device_match = re.fullmatch(r"([0-9]{1,20}):([0-9]{1,20})", device) \
            if isinstance(device, str) else None
        if (device_match is None
                or any(int(part) > 2**64 - 1 for part in device_match.groups())):
            return None
        filesystem = entry["filesystem"]
        location = entry["location"]
        propagation = entry["propagation"]
        if (not isinstance(filesystem, str)
                or (filesystem not in WORKSPACE_FILESYSTEMS and filesystem != "unknown")
                or not isinstance(location, str)
                or location not in WORKSPACE_PROC_MOUNT_LOCATIONS
                or type(entry["root_is_slash"]) is not bool
                or any(type(entry[name]) is not bool for name in (
                    "read_only", "nosuid", "nodev", "noexec", "super_read_only"))
                or type(propagation) is not list or len(propagation) > 4
                or any(not isinstance(item, str) or item not in WORKSPACE_MOUNT_PROPAGATION
                       for item in propagation)
                or len(set(propagation)) != len(propagation)):
            return None
        normalized_entries.append({
            "mount_id": normalized_mount_id,
            "parent_mount_id": str(parent_number),
            "device": ":".join(str(int(part)) for part in device_match.groups()),
            "location": location,
            "filesystem": filesystem,
            "root_is_slash": entry["root_is_slash"],
            "read_only": entry["read_only"],
            "nosuid": entry["nosuid"],
            "nodev": entry["nodev"],
            "noexec": entry["noexec"],
            "super_read_only": entry["super_read_only"],
            "propagation": sorted(propagation),
        })
    return {
        "state": "available",
        "selection_complete": complete,
        "matched_entries": matched,
        "omitted_entries": omitted,
        "entries": normalized_entries,
    }


def normalize_workspace_child_state(value) -> dict[str, object] | None:
    """Validate and project child diagnostics to a path-free allowlisted shape."""
    if type(value) is not dict or not set(value).issubset(WORKSPACE_CHILD_ROOT_FIELDS):
        return None
    if "diagnostics" in value:
        if set(value) != {"diagnostics"} or value["diagnostics"] not in (
                "unavailable", "bounded-state-exceeded"):
            return None
        return {"diagnostics": "unavailable"}
    if (not WORKSPACE_CHILD_BASE_STATE_FIELDS.issubset(value)
            or not set(value).issubset(WORKSPACE_CHILD_STATE_FIELDS)):
        return None

    normalized: dict[str, object] = {}
    if "namespaces" in value:
        namespaces = value["namespaces"]
        if type(namespaces) is not dict or set(namespaces) != WORKSPACE_NAMESPACE_NAMES:
            return None
        safe_namespaces = {}
        for name, raw_id in namespaces.items():
            if not isinstance(raw_id, str):
                return None
            if re.fullmatch(r"[0-9]{1,20}", raw_id):
                if int(raw_id) > 2**64 - 1:
                    return None
                safe_namespaces[name] = raw_id
            elif raw_id in WORKSPACE_DIAGNOSTIC_ERROR_TOKENS:
                safe_namespaces[name] = raw_id
            else:
                return None
        normalized["namespaces"] = safe_namespaces

    if "status" in value:
        status = value["status"]
        if isinstance(status, str):
            if status not in WORKSPACE_DIAGNOSTIC_ERROR_TOKENS:
                return None
            normalized["status"] = status
        elif type(status) is dict and set(status).issubset(WORKSPACE_STATUS_FIELDS):
            safe_status = {}
            for name, raw_value in status.items():
                if not isinstance(raw_value, str) or len(raw_value) > 128:
                    return None
                if name == "NSpid":
                    safe_value = (_workspace_numeric_tokens(
                        raw_value, maximum=2**32 - 1, count=4) and "redacted")
                elif name in ("Uid", "Gid"):
                    safe_value = _workspace_numeric_tokens(
                        raw_value, maximum=2**32 - 1, count=4)
                elif name.startswith("Cap"):
                    safe_value = (raw_value if re.fullmatch(r"[0-9A-Fa-f]{1,16}",
                                                            raw_value) else None)
                else:
                    maximum = 1 if name == "NoNewPrivs" else 2
                    safe_value = _workspace_numeric_tokens(
                        raw_value, maximum=maximum, count=1)
                if safe_value is None:
                    return None
                safe_status[name] = safe_value
            normalized["status"] = safe_status
        else:
            return None

    for name in ("uid_map", "gid_map"):
        if name in value:
            rows = _workspace_mapping_rows(value[name])
            if rows is None:
                return None
            normalized[name] = rows

    if "setgroups" in value:
        setgroups = value["setgroups"]
        if (not isinstance(setgroups, str)
                or (setgroups not in ("allow", "deny")
                    and setgroups not in WORKSPACE_DIAGNOSTIC_ERROR_TOKENS)):
            return None
        normalized["setgroups"] = setgroups

    if "security_label" in value:
        label = value["security_label"]
        if label not in ("unavailable", "unconfined", "confined-enforce",
                         "confined-complain", "confined-unknown"):
            return None
        normalized["security_label"] = label

    if "mounts" in value:
        mounts = value["mounts"]
        if type(mounts) is not dict or set(mounts) != WORKSPACE_MOUNT_TARGETS:
            return None
        safe_mounts = {}
        for target, raw_entries in mounts.items():
            entries = _workspace_mount_entries(raw_entries)
            if entries is None:
                return None
            safe_mounts[target] = entries
        normalized["mounts"] = safe_mounts

    if "kernel_release" in value:
        kernel_release = _workspace_kernel_release(value["kernel_release"])
        if kernel_release is None:
            return None
        normalized["kernel_release"] = kernel_release

    if "proc_mount_tree" in value:
        proc_mount_tree = _workspace_proc_mount_tree(value["proc_mount_tree"])
        if proc_mount_tree is None:
            return None
        normalized["proc_mount_tree"] = proc_mount_tree

    if len(json.dumps(normalized, separators=(",", ":"), ensure_ascii=True).encode("ascii")) \
            > WORKSPACE_CHILD_STATE_MAX_BYTES:
        return None

    return normalized or None


def _safe_workspace_diagnostic_record(
        value, workspace_unit: str, invocation_id: str | None, *,
        record_bytes: int) -> tuple[dict[str, object] | None, bool, bool]:
    """Return one shared-contract diagnostic, malformed state, and recognition."""
    if type(value) is not dict or value.get("_SYSTEMD_UNIT") != workspace_unit:
        return None, False, False
    if invocation_id is not None:
        observed_invocation = value.get("_SYSTEMD_INVOCATION_ID")
        if (not isinstance(observed_invocation, str)
                or observed_invocation.lower() != invocation_id.lower()):
            return None, False, False
    message = value.get("MESSAGE")
    if not isinstance(message, str):
        return None, False, False
    diagnostic, recognized = WORKSPACE_POLICY.decode_workspace_diagnostic(message)
    if not recognized:
        return None, False, False
    if (diagnostic is None or record_bytes > WORKSPACE_JOURNAL_MAX_RECORD_BYTES
            or len(message.encode("utf-8", "replace")) > WORKSPACE_JOURNAL_MAX_RECORD_BYTES):
        return None, True, True
    result = dict(diagnostic)
    malformed = False
    if "child_state" in result:
        child_state = normalize_workspace_child_state(result["child_state"])
        malformed = child_state is None
        result["child_state"] = child_state or {"diagnostics": "unavailable"}
    return result, malformed, True


def _safe_workspace_journal_message(message: str) -> str | None:
    """Keep useful human journal text while redacting credentials and private paths."""
    if not isinstance(message, str) or not message:
        return None
    # Replace paths before the general sanitizer so a private path component
    # such as ``secret:`` cannot be mistaken for a credential assignment and
    # discard the useful error message that follows it.
    safe = message
    safe = WORKSPACE_JOURNAL_SENSITIVE_FIELD_RE.sub(
        "[REDACTED]", safe)
    safe = WORKSPACE_JOURNAL_URL_RE.sub("[REDACTED URL]", safe)

    def redact_quoted_path(match: re.Match[str]) -> str:
        quote = '"' if match.group("double") is not None else "'"
        path = match.group("double") or match.group("single")
        if path in WORKSPACE_JOURNAL_SAFE_PATHS:
            return match.group(0)
        return f"{quote}[REDACTED PATH]{quote}"

    safe = WORKSPACE_JOURNAL_QUOTED_ABSOLUTE_PATH_RE.sub(redact_quoted_path, safe)
    safe = WORKSPACE_JOURNAL_UNMATCHED_QUOTED_ABSOLUTE_PATH_RE.sub(
        "[REDACTED PATH]", safe)

    def redact_path(match: re.Match[str]) -> str:
        path = match.group(0)
        trimmed = path.rstrip(".,;:!?)]}")
        if trimmed in WORKSPACE_JOURNAL_SAFE_PATHS:
            return trimmed + path[len(trimmed):]
        return "[REDACTED PATH]"

    safe = WORKSPACE_JOURNAL_ABSOLUTE_PATH_RE.sub(redact_path, safe)
    safe = WORKSPACE_JOURNAL_RELATIVE_PRIVATE_PATH_RE.sub("[REDACTED PATH]", safe)
    safe = WORKSPACE_JOURNAL_PROFILE_LABEL_RE.sub("profile [REDACTED]", safe)
    safe = WORKSPACE_JOURNAL_EXIT_STATUS_RE.sub(r"status=\1", safe)
    safe = STAGE_REPORTING.sanitize_output(
        safe, limit=WORKSPACE_JOURNAL_MAX_RECORD_BYTES)
    if not safe:
        return None
    safe = " ".join(safe.replace("\r", " ").replace("\n", " ").split())
    if not safe:
        return None
    encoded = safe.encode("utf-8", "replace")
    if len(encoded) > WORKSPACE_JOURNAL_MAX_MESSAGE_BYTES:
        safe = (encoded[:WORKSPACE_JOURNAL_MAX_MESSAGE_BYTES - 3]
                .decode("utf-8", "ignore") + "…")
    return safe


def _workspace_journal_record_matches_scope(
        value, workspace_unit: str, invocation_id: str | None) -> bool:
    return _profile_unit_journal_record_matches_scope(
        value, workspace_unit, invocation_id)


def _workspace_daemon_error_class(message: str) -> str:
    lowered = message.casefold()
    if any(token in lowered for token in ("panic", "panicked at", "assertion failed")):
        return "panic"
    if any(token in lowered for token in (
            "permission denied", "operation not permitted", "access denied")):
        return "permission"
    if any(token in lowered for token in (
            "protocol error", "invalid message", "invalid request", "unexpected eof",
            "unknown opcode")):
        return "protocol"
    if any(token in lowered for token in (
            "unknown option", "invalid argument", "invalid configuration",
            "failed to parse configuration")):
        return "configuration"
    if any(token in lowered for token in (
            "input/output error", "i/o error", "no such file or directory",
            "broken pipe", "connection refused", "connection reset", "timed out",
            "timeout", "failed to open", "failed to read", "failed to write",
            "failed to create", "failed to initialize", "failed to mount")):
        return "io"
    return "unclassified"


def _workspace_daemon_numeric_field(value) -> int | None:
    if type(value) is int:
        numeric = value
    elif isinstance(value, str) and re.fullmatch(r"[0-9]{1,3}", value):
        numeric = int(value)
    else:
        return None
    return numeric if 0 <= numeric <= 255 else None


def _safe_workspace_daemon_error_event(
        value, workspace_unit: str, invocation_id: str | None, *,
        record_bytes: int) -> str | None:
    """Identify daemon error records by scoped unit/invocation and fixed identity fields."""
    if (not _workspace_journal_record_matches_scope(
            value, workspace_unit, invocation_id)
            or record_bytes > WORKSPACE_JOURNAL_MAX_RECORD_BYTES):
        return None
    message = value.get("MESSAGE")
    if (not isinstance(message, str)
            or len(message.encode("utf-8", "replace")) > WORKSPACE_JOURNAL_MAX_RECORD_BYTES):
        return None

    executable = value.get("_EXE")
    executable_is_daemon = (
        isinstance(executable, str) and len(executable) <= 4096
        and executable.startswith("/") and executable.rsplit("/", 1)[-1] == "virtiofsd")
    identity_matches = sum((
        value.get("_COMM") == "virtiofsd",
        value.get("SYSLOG_IDENTIFIER") == "virtiofsd",
        executable_is_daemon,
    ))
    if identity_matches < 2:
        return None

    priority = _workspace_daemon_numeric_field(value.get("PRIORITY"))
    if priority not in WORKSPACE_DAEMON_ERROR_PRIORITIES:
        return None
    event_class = _workspace_daemon_error_class(message)
    if event_class not in WORKSPACE_DAEMON_ERROR_CLASSES:
        event_class = "unclassified"
    rendered = f"daemon_error daemon=virtiofsd class={event_class} priority={priority}"

    exit_statuses = [value.get(name) for name in ("_EXIT_STATUS", "EXIT_STATUS")
                     if name in value]
    if exit_statuses:
        normalized_statuses = [_workspace_daemon_numeric_field(item)
                               for item in exit_statuses]
        if (all(status is not None for status in normalized_statuses)
                and len(set(normalized_statuses)) == 1):
            rendered += f" status={normalized_statuses[0]}"
    return rendered


def _profile_journal_command_failure_details(
        exit_status: int | str, stderr: bytes | str | None, *, unit: str,
        invocation_id: str | None, output_truncated: bool = False) -> str:
    """Project a bounded journalctl failure without echoing private identifiers or paths."""
    if type(exit_status) is int and -255 <= exit_status <= 255:
        exit_value = str(exit_status)
    elif exit_status == "timeout":
        exit_value = "timeout"
    else:
        exit_value = "unknown"
    raw_stderr = (stderr.decode("utf-8", "replace") if isinstance(stderr, bytes)
                  else stderr if isinstance(stderr, str) else "")
    safe = SINGLETON_CI.sanitize_diagnostic_output(raw_stderr)
    if isinstance(unit, str) and unit:
        safe = safe.replace(unit, "[GENERATED UNIT]")
    if isinstance(invocation_id, str) and invocation_id:
        safe = re.sub(re.escape(invocation_id), "[INVOCATION]", safe, flags=re.IGNORECASE)
    cursor = PROFILE_JOURNAL_CURSOR
    if isinstance(cursor, str) and cursor:
        safe = safe.replace(cursor, "[CURSOR]")
    safe = WORKSPACE_JOURNAL_URL_RE.sub("[REDACTED URL]", safe)
    safe = WORKSPACE_JOURNAL_ABSOLUTE_PATH_RE.sub("[REDACTED PATH]", safe)
    safe = WORKSPACE_JOURNAL_RELATIVE_PRIVATE_PATH_RE.sub("[REDACTED PATH]", safe)
    safe = WORKSPACE_JOURNAL_PROFILE_LABEL_RE.sub("profile [REDACTED]", safe)
    safe = re.sub(r"\s+", " ", safe).strip().replace('"', "'")
    if not safe:
        safe = "[empty]"
    encoded = safe.encode("utf-8", "replace")
    if len(encoded) > PROFILE_JOURNAL_COMMAND_STDERR_LIMIT:
        marker = "…[truncated]"
        budget = PROFILE_JOURNAL_COMMAND_STDERR_LIMIT - len(marker.encode("utf-8"))
        safe = encoded[:budget].decode("utf-8", "ignore") + marker
    detail = f"exit={exit_value} stderr={safe}"
    if output_truncated:
        detail += " output_truncated=true"
    return detail


def summarize_workspace_unit_journal_output(
        output: str, workspace_unit: str, invocation_id: str | None, *,
        returncode: int = 0, truncated: bool = False,
        command_timed_out: bool = False,
        command_stderr: bytes | str | None = None) -> str:
    """Render structured failures and bounded, scoped, sanitized unit messages."""
    if not isinstance(output, str):
        return "state=unavailable reason=invalid-output"
    if (not isinstance(workspace_unit, str)
            or PROFILE_WORKSPACE_UNIT_RE.fullmatch(workspace_unit) is None):
        return "state=unavailable reason=invalid-generated-unit"
    if (invocation_id is not None and (not isinstance(invocation_id, str)
            or SYSTEMD_INVOCATION_ID_RE.fullmatch(invocation_id) is None
            or set(invocation_id) == {"0"})):
        return "state=unavailable reason=invalid-invocation-id"

    # Bound encoding work even for callers other than run_process(), whose
    # output_limit is also fixed. The retained bytes are a chronological prefix.
    candidate = output[:WORKSPACE_JOURNAL_MAX_BYTES + 1]
    candidate_bytes = candidate.encode("utf-8", "replace")
    byte_limited = (len(output) > len(candidate)
                    or len(candidate_bytes) > WORKSPACE_JOURNAL_MAX_BYTES)
    bounded_output = candidate_bytes[:WORKSPACE_JOURNAL_MAX_BYTES].decode(
        "utf-8", "ignore")
    capture_may_end_mid_record = truncated or byte_limited
    records = bounded_output.splitlines()
    omitted_records = 0
    has_unterminated_tail = bool(bounded_output) and not bounded_output.endswith(("\n", "\r"))
    if capture_may_end_mid_record and has_unterminated_tail and records:
        # A truncated JSON line is not a record. Keep a syntactically complete
        # final object when the capture happened to end exactly at its boundary.
        try:
            json.loads(records[-1])
        except (TypeError, ValueError, json.JSONDecodeError, RecursionError):
            records.pop()
            omitted_records += 1

    partial_reasons = []
    if truncated:
        partial_reasons.append("output-truncated")
    if command_timed_out:
        partial_reasons.append("journal-command-timeout")
    if byte_limited:
        partial_reasons.append("output-oversized")
    if len(records) > WORKSPACE_JOURNAL_LIMIT:
        omitted_records += len(records) - WORKSPACE_JOURNAL_LIMIT
        records = records[:WORKSPACE_JOURNAL_LIMIT]
        partial_reasons.append("record-count-exceeded")

    if returncode != 0 or command_timed_out:
        captured_record = False
        for record in records:
            try:
                captured = json.loads(record)
            except (TypeError, ValueError, json.JSONDecodeError, RecursionError):
                continue
            if type(captured) is dict:
                captured_record = True
                break
        if not captured_record:
            reason = ("journal-command-timeout" if command_timed_out
                      else "journal-command-failed")
            exit_status: int | str = "timeout" if command_timed_out else returncode
            detail = _profile_journal_command_failure_details(
                exit_status, command_stderr, unit=workspace_unit,
                invocation_id=invocation_id, output_truncated=truncated)
            return f"state=unavailable reason={reason} {detail}"
        if returncode != 0:
            partial_reasons.append("journal-command-failed")

    failures: list[dict[str, object]] = []
    refusal_messages: list[str] = []
    journal_messages: list[str] = []
    malformed = 0
    ignored = 0
    for record in records:
        if not record:
            continue
        try:
            value = json.loads(
                record, object_pairs_hook=_workspace_json_object_without_duplicates,
                parse_constant=lambda _value: (_ for _ in ()).throw(ValueError("invalid JSON number")))
        except (TypeError, ValueError, json.JSONDecodeError, RecursionError):
            malformed += 1
            continue
        failure, is_malformed, recognized = _safe_workspace_diagnostic_record(
            value, workspace_unit, invocation_id,
            record_bytes=len(record.encode("utf-8", "replace")))
        if not recognized and type(value) is dict and value.get("MESSAGE") is not None:
            daemon_event = _safe_workspace_daemon_error_event(
                value, workspace_unit, invocation_id,
                record_bytes=len(record.encode("utf-8", "replace")))
            if daemon_event and daemon_event not in journal_messages:
                journal_messages.append(daemon_event)

            strict_scope = _workspace_journal_record_matches_scope(
                value, workspace_unit, invocation_id)
            if strict_scope:
                message = value.get("MESSAGE")
                if (isinstance(message, str)
                        and len(message.encode("utf-8", "replace"))
                        <= WORKSPACE_JOURNAL_MAX_RECORD_BYTES):
                    _projected, structured = WORKSPACE_POLICY.decode_workspace_diagnostic(message)
                    # Structured bootstrap records are already rendered through
                    # the shared path-free projection above. Never echo their JSON.
                    if structured:
                        message = None
                    safe_message = _safe_workspace_journal_message(message)
                    if safe_message:
                        destination = (refusal_messages
                                       if message.lstrip().startswith("REFUSED:")
                                       else journal_messages)
                        if safe_message not in destination:
                            destination.append(safe_message)
        if not recognized:
            ignored += 1
            continue
        if is_malformed:
            malformed += 1
        if failure is not None:
            failures.append(failure)

    scope = "unit-after-cursor"
    if partial_reasons:
        header = (f"state=partial scope={scope} records={len(failures)} "
                  f"malformed={malformed} ignored={ignored} "
                  f"partial_reason={'+'.join(partial_reasons)} "
                  f"omitted_records={omitted_records}")
        if truncated or byte_limited or returncode != 0:
            header += " omitted_records_unknown=true"
    else:
        header = (f"state=available scope={scope} records={len(failures)} "
                  f"malformed={malformed} ignored={ignored}")
    lines = [header,
             "diagnostic_only=repeat-hosted-KVM-qualification-before-any-sandbox-policy-change"]
    if returncode != 0 or command_timed_out:
        exit_status = "timeout" if command_timed_out else returncode
        lines.append("journal_command_failure " + _profile_journal_command_failure_details(
            exit_status, command_stderr, unit=workspace_unit,
            invocation_id=invocation_id, output_truncated=truncated))
    projected_messages: list[str] = []
    for message in refusal_messages + journal_messages:
        if message not in projected_messages:
            projected_messages.append(message)
    for index, message in enumerate(
            projected_messages[:WORKSPACE_JOURNAL_MAX_MESSAGES], start=1):
        lines.append(f"journal_message[{index}]={message}")
    if len(projected_messages) > WORKSPACE_JOURNAL_MAX_MESSAGES:
        lines.append(f"additional_journal_messages_omitted="
                     f"{len(projected_messages) - WORKSPACE_JOURNAL_MAX_MESSAGES}")
    primary = [failure for failure in failures
               if WORKSPACE_POLICY.workspace_diagnostic_is_primary(failure)]
    cleanup = [failure for failure in failures if failure not in primary]
    ordered = primary + cleanup
    same_invocation_primary = invocation_id is not None and bool(primary)
    for index, failure in enumerate(ordered[:WORKSPACE_JOURNAL_MAX_FAILURES], start=1):
        errno_value = failure["errno"]
        errno_text = errno_value if errno_value is not None else "none"
        rendered = (
            f"failure[{index}] kind={failure['kind']} stage={failure['stage']} "
            f"errno={errno_text} ({failure['error']})")
        if "syscall" in failure:
            rendered = rendered.replace(
                f"errno={errno_text}",
                f"syscall={failure['syscall']} errno={errno_text}")
        if failure["kind"] == "pid1-handoff" and failure["stage"] == "release-eof":
            relation = "downstream" if same_invocation_primary else "cause-unknown"
            rendered += f" relation={relation}"
        lines.append(rendered)
        if "child_state" in failure:
            lines.append("child_state=" + json.dumps(
                failure["child_state"], sort_keys=True, separators=(",", ":")))
    if len(ordered) > WORKSPACE_JOURNAL_MAX_FAILURES:
        lines.append(f"additional_failures_omitted={len(ordered) - WORKSPACE_JOURNAL_MAX_FAILURES}")
    return "\n".join(lines)


def workspace_unit_journal_diagnostic_summary(
        workspace_unit: str, invocation_id: str | None) -> str:
    command = workspace_unit_journal_diagnostic_command(workspace_unit, invocation_id)
    if command is None:
        if not PROFILE_JOURNAL_CURSOR:
            reason = "no-qualification-cursor"
        elif (not isinstance(PROFILE_JOURNAL_CURSOR, str)
              or KERNEL_JOURNAL_CURSOR_RE.fullmatch(PROFILE_JOURNAL_CURSOR) is None):
            reason = "invalid-qualification-cursor"
        elif (not isinstance(workspace_unit, str)
              or PROFILE_WORKSPACE_UNIT_RE.fullmatch(workspace_unit) is None):
            reason = "invalid-generated-unit"
        else:
            reason = "invalid-invocation-id"
        return f"state=unavailable reason={reason}"
    try:
        result = STAGE_REPORTING.run_process(
            command, timeout=WORKSPACE_JOURNAL_TIMEOUT, capture=True, stream=False,
            output_limit=WORKSPACE_JOURNAL_MAX_BYTES, kill_on_output_limit=False,
            preserve_capture_prefix=True)
        raw_output = result.stdout or b""
        if isinstance(raw_output, bytes):
            raw_output = raw_output.decode("utf-8", "replace")
        return summarize_workspace_unit_journal_output(
            raw_output, workspace_unit, invocation_id,
            returncode=result.returncode,
            truncated=bool(getattr(result, "output_truncated", False)),
            command_stderr=result.stderr or b"")
    except subprocess.TimeoutExpired as error:
        # The shared runner bounds and reaps the process, and attaches any
        # captured prefix to TimeoutExpired.output. Parse only complete bounded
        # journal records; the summary never echoes raw command output.
        raw_output = error.output or error.stdout or b""
        if isinstance(raw_output, bytes):
            raw_output = raw_output.decode("utf-8", "replace")
        if not isinstance(raw_output, str):
            raw_output = ""
        return summarize_workspace_unit_journal_output(
            raw_output, workspace_unit, invocation_id,
            truncated=True, command_timed_out=True, command_stderr=error.stderr)
    except Exception:
        # Optional journal evidence must never expose command output or paths.
        return "state=unavailable reason=journal-command-unavailable"


def append_workspace_unit_journal_diagnostic(
        lines: list[str], workspace_unit: str, invocation_id: str | None) -> None:
    lines.append("--- profile-workspace-service-journal (safe bootstrap projection included) ---")
    lines.extend(workspace_unit_journal_diagnostic_summary(
        workspace_unit, invocation_id).splitlines())


def profile_unit_journal_diagnostic_command(
        unit: str, invocation_id: str | None) -> list[str] | None:
    """Build a bounded current-boot query from the profile qualification boundary."""
    cursor = PROFILE_JOURNAL_CURSOR
    if (not isinstance(cursor, str) or KERNEL_JOURNAL_CURSOR_RE.fullmatch(cursor) is None
            or _profile_unit_role(unit) is None):
        return None
    if (invocation_id is not None
            and (not isinstance(invocation_id, str)
                 or SYSTEMD_INVOCATION_ID_RE.fullmatch(invocation_id) is None
                 or set(invocation_id) == {"0"})):
        return None
    fields = ("_SYSTEMD_UNIT,_SYSTEMD_INVOCATION_ID,UNIT,INVOCATION_ID,"
              "_PID,_COMM,MESSAGE")
    return ["/usr/bin/sudo", "-n", "/usr/bin/journalctl", "--no-pager",
            "--boot=0", f"--after-cursor={cursor}", "--unit", unit,
            "--output=json", f"--output-fields={fields}"]


def _profile_unit_journal_record_matches_scope(
        value: object, unit: str, invocation_id: str | None) -> bool:
    """Accept exact-unit records, applying invocation attribution when available."""
    if type(value) is not dict:
        return False
    def invocation_matches(field: str) -> bool:
        observed = value.get(field)
        if invocation_id is None:
            return observed is None or (
                isinstance(observed, str)
                and SYSTEMD_INVOCATION_ID_RE.fullmatch(observed) is not None
                and set(observed) != {"0"})
        return (isinstance(observed, str)
                and SYSTEMD_INVOCATION_ID_RE.fullmatch(observed) is not None
                and observed.lower() == invocation_id.lower())

    service_match = (
        value.get("_SYSTEMD_UNIT") == unit
        and invocation_matches("_SYSTEMD_INVOCATION_ID"))
    if service_match:
        return True
    # systemd's manager records carry UNIT/INVOCATION_ID as ordinary fields.
    # Those fields alone are forgeable; accept them only when journald's trusted
    # process metadata identifies PID 1 running systemd.
    return (
        value.get("UNIT") == unit
        and invocation_matches("INVOCATION_ID")
        and value.get("_PID") == "1"
        and value.get("_COMM") == "systemd")


def summarize_profile_unit_journal_output(
        output: str, unit: str, invocation_id: str | None, *,
        returncode: int = 0, truncated: bool = False,
        command_timed_out: bool = False,
        command_stderr: bytes | str | None = None) -> str:
    """Project complete records from a bounded exact-unit journal prefix."""
    if not isinstance(output, str):
        return "state=unavailable reason=invalid-output"
    if _profile_unit_role(unit) is None:
        return "state=unavailable reason=invalid-generated-unit"
    if (invocation_id is not None
            and (not isinstance(invocation_id, str)
                 or SYSTEMD_INVOCATION_ID_RE.fullmatch(invocation_id) is None
                 or set(invocation_id) == {"0"})):
        return "state=unavailable reason=invalid-invocation-id"
    candidate = output[:PROFILE_UNIT_JOURNAL_MAX_BYTES + 1]
    candidate_bytes = candidate.encode("utf-8", "replace")
    byte_limited = (len(output) > len(candidate)
                    or len(candidate_bytes) > PROFILE_UNIT_JOURNAL_MAX_BYTES)
    bounded_output = candidate_bytes[:PROFILE_UNIT_JOURNAL_MAX_BYTES].decode(
        "utf-8", "ignore")
    records = bounded_output.splitlines()
    capture_incomplete = truncated or byte_limited or command_timed_out or returncode != 0
    trailing_record_discarded = False
    has_unterminated_tail = bool(bounded_output) and not bounded_output.endswith(("\n", "\r"))
    if capture_incomplete and has_unterminated_tail and records:
        try:
            json.loads(records[-1])
        except (TypeError, ValueError, json.JSONDecodeError, RecursionError):
            records.pop()
            trailing_record_discarded = True
    partial_reasons: list[str] = []
    if truncated or byte_limited:
        partial_reasons.append("output-truncated")
    if command_timed_out:
        partial_reasons.append("journal-command-timeout")
    elif returncode != 0:
        partial_reasons.append("journal-command-failed")
    if len(records) > PROFILE_UNIT_JOURNAL_LIMIT:
        records = records[:PROFILE_UNIT_JOURNAL_LIMIT]
        partial_reasons.append("record-count-exceeded")
    refusal_messages: list[str] = []
    messages: list[str] = []
    malformed = ignored = scoped = 0
    for record in records:
        if not record:
            continue
        if len(record.encode("utf-8", "replace")) > WORKSPACE_JOURNAL_MAX_RECORD_BYTES:
            malformed += 1
            continue
        try:
            value = json.loads(
                record, object_pairs_hook=_workspace_json_object_without_duplicates,
                parse_constant=lambda _value: (_ for _ in ()).throw(ValueError("invalid JSON number")))
        except (TypeError, ValueError, json.JSONDecodeError, RecursionError):
            malformed += 1
            continue
        if not _profile_unit_journal_record_matches_scope(
                value, unit, invocation_id):
            ignored += 1
            continue
        scoped += 1
        message = value.get("MESSAGE")
        if (not isinstance(message, str)
                or len(message.encode("utf-8", "replace"))
                > WORKSPACE_JOURNAL_MAX_RECORD_BYTES):
            ignored += 1
            continue
        safe_message = _safe_workspace_journal_message(message)
        if safe_message:
            safe_message = safe_message.replace(unit, "[GENERATED UNIT]")
            if invocation_id is not None:
                safe_message = re.sub(
                    re.escape(invocation_id), "[INVOCATION]", safe_message,
                    flags=re.IGNORECASE)
            destination = refusal_messages if message.lstrip().startswith("REFUSED:") else messages
            if safe_message not in destination:
                destination.append(safe_message)

    incomplete = bool(partial_reasons)
    state = "partial" if incomplete else "available"
    header = (f"state={state} scope=unit-start-boundary records={scoped} "
              f"malformed={malformed} ignored={ignored}")
    if incomplete:
        header += f" partial_reason={'+'.join(partial_reasons)} incomplete=true"
        if truncated or byte_limited or command_timed_out or returncode != 0:
            header += " omitted_records_unknown=true"
    if trailing_record_discarded:
        header += " trailing_record_discarded=true"
    lines = [header]
    if command_timed_out or returncode != 0:
        exit_status: int | str = "timeout" if command_timed_out else returncode
        lines.append("journal_command_failure " + _profile_journal_command_failure_details(
            exit_status, command_stderr, unit=unit, invocation_id=invocation_id,
            output_truncated=truncated or byte_limited or command_timed_out))
    projected_messages: list[str] = []
    for message in refusal_messages + messages:
        if message not in projected_messages:
            projected_messages.append(message)
    for index, message in enumerate(
            projected_messages[:WORKSPACE_JOURNAL_MAX_MESSAGES], 1):
        lines.append(f"journal_message[{index}]={message}")
    if len(projected_messages) > WORKSPACE_JOURNAL_MAX_MESSAGES:
        lines.append(f"additional_journal_messages_omitted="
                     f"{len(projected_messages) - WORKSPACE_JOURNAL_MAX_MESSAGES}")
    return "\n".join(lines)


def profile_unit_journal_diagnostic_summary(unit: str, invocation_id: str | None) -> str:
    command = profile_unit_journal_diagnostic_command(unit, invocation_id)
    if command is None:
        if not PROFILE_JOURNAL_CURSOR:
            reason = "no-qualification-cursor"
        elif (not isinstance(PROFILE_JOURNAL_CURSOR, str)
              or KERNEL_JOURNAL_CURSOR_RE.fullmatch(PROFILE_JOURNAL_CURSOR) is None):
            reason = "invalid-qualification-cursor"
        elif _profile_unit_role(unit) is None:
            reason = "invalid-generated-unit"
        elif invocation_id is not None:
            reason = "invalid-invocation-id"
        else:
            reason = "invalid-generated-unit"
        return f"state=unavailable reason={reason}"
    try:
        result = STAGE_REPORTING.run_process(
            command, timeout=WORKSPACE_JOURNAL_TIMEOUT, capture=True, stream=False,
            output_limit=PROFILE_UNIT_JOURNAL_MAX_BYTES, kill_on_output_limit=False,
            preserve_capture_prefix=True)
        raw_output = result.stdout or b""
        if isinstance(raw_output, bytes):
            raw_output = raw_output.decode("utf-8", "replace")
        return summarize_profile_unit_journal_output(
            raw_output, unit, invocation_id, returncode=result.returncode,
            truncated=bool(getattr(result, "output_truncated", False)),
            command_stderr=result.stderr or b"")
    except subprocess.TimeoutExpired as error:
        raw_output = error.output or error.stdout or b""
        if isinstance(raw_output, bytes):
            raw_output = raw_output.decode("utf-8", "replace")
        if not isinstance(raw_output, str):
            raw_output = ""
        return summarize_profile_unit_journal_output(
            raw_output, unit, invocation_id, truncated=True, command_timed_out=True,
            command_stderr=error.stderr)
    except Exception:
        return "state=unavailable reason=journal-command-unavailable"


def append_profile_unit_journal_diagnostic(
        lines: list[str], unit: str, invocation_id: str | None) -> None:
    prefix = _profile_unit_diagnostic_prefix(unit).replace("_", "-")
    lines.append(f"--- {prefix}-unit-journal ---")
    lines.extend(profile_unit_journal_diagnostic_summary(unit, invocation_id).splitlines())


def profile_route_journal_diagnostic_command() -> list[str] | None:
    """Build a bounded cursor-scoped query for fixed profile SSH/TUI markers."""
    cursor = PROFILE_JOURNAL_CURSOR
    if (not isinstance(cursor, str)
            or KERNEL_JOURNAL_CURSOR_RE.fullmatch(cursor) is None):
        return None
    fields = "SYSLOG_IDENTIFIER,MESSAGE"
    return ["/usr/bin/sudo", "-n", "/usr/bin/journalctl", "--no-pager",
            "--boot=0", f"--after-cursor={cursor}",
            f"--identifier={PROFILE_ROUTE_JOURNAL_IDENTIFIER}",
            f"--lines={PROFILE_ROUTE_JOURNAL_LIMIT}", "--output=json",
            f"--output-fields={fields}"]


def summarize_profile_route_journal_output(
        output: str, *, returncode: int = 0, truncated: bool = False,
        command_timed_out: bool = False) -> str:
    """Project only fixed SSH/TUI phases and numeric SSH exit status."""
    if returncode != 0:
        return "state=unavailable reason=journal-command-failed"
    if command_timed_out:
        return "state=unavailable reason=journal-command-timeout"
    if truncated:
        return "state=unavailable reason=output-truncated"
    if not isinstance(output, str):
        return "state=unavailable reason=invalid-output"
    if len(output.encode("utf-8", "replace")) > PROFILE_ROUTE_JOURNAL_MAX_BYTES:
        return "state=unavailable reason=output-oversized"

    records = output.splitlines()
    if len(records) > PROFILE_ROUTE_JOURNAL_LIMIT:
        return "state=unavailable reason=record-count-exceeded"
    events: list[str] = []
    route_results: dict[str, str] = {}
    malformed = 0
    for record in records:
        if not record:
            continue
        if len(record.encode("utf-8", "replace")) > PROFILE_ROUTE_JOURNAL_MAX_RECORD_BYTES:
            malformed += 1
            continue
        try:
            value = json.loads(record)
        except (json.JSONDecodeError, ValueError, RecursionError):
            malformed += 1
            continue
        if (type(value) is not dict
                or value.get("SYSLOG_IDENTIFIER") != PROFILE_ROUTE_JOURNAL_IDENTIFIER
                or not isinstance(value.get("MESSAGE"), str)):
            malformed += 1
            continue
        match = PROFILE_ROUTE_JOURNAL_MESSAGE_RE.fullmatch(value["MESSAGE"])
        if match is None:
            continue
        operation, phase, raw_status = match.groups()
        if phase not in PROFILE_ROUTE_JOURNAL_PHASES:
            continue
        if raw_status is not None and (phase != "ssh_exec_returned"
                                       or int(raw_status) > 255):
            malformed += 1
            continue
        event = f"operation={operation} phase={phase}"
        if raw_status is not None:
            event += f" status={raw_status}"
        events.append(event)
        if phase == "request_received":
            route_results[operation] = "incomplete"
        elif phase == "helper_refused":
            route_results[operation] = "helper_refused"
        elif phase == "ssh_exec_returned":
            route_results[operation] = (
                f"ssh_exit status={raw_status}" if raw_status is not None else "ssh_returned")

    lines = [f"state=available records={len(events)} malformed={malformed}"]
    selected_events = events[-PROFILE_ROUTE_JOURNAL_MAX_EVENTS:]
    for index, event in enumerate(selected_events, start=1):
        lines.append(f"route_event[{index}]={event}")
    if len(events) > PROFILE_ROUTE_JOURNAL_MAX_EVENTS:
        lines.append(f"additional_route_events_omitted="
                     f"{len(events) - PROFILE_ROUTE_JOURNAL_MAX_EVENTS}")
    for operation in ("ssh", "tui"):
        if operation in route_results:
            lines.append(f"route_result[{operation}]={route_results[operation]}")
    return "\n".join(lines)


def profile_route_journal_diagnostic_summary() -> str:
    command = profile_route_journal_diagnostic_command()
    if command is None:
        reason = ("no-qualification-cursor" if not PROFILE_JOURNAL_CURSOR
                  else "invalid-qualification-cursor")
        return f"state=unavailable reason={reason}"
    try:
        result = STAGE_REPORTING.run_process(
            command, timeout=PROFILE_ROUTE_JOURNAL_TIMEOUT, capture=True, stream=False,
            output_limit=PROFILE_ROUTE_JOURNAL_MAX_BYTES, kill_on_output_limit=False,
            preserve_capture_prefix=True)
        raw_output = result.stdout or b""
        if isinstance(raw_output, bytes):
            raw_output = raw_output.decode("utf-8", "replace")
        return summarize_profile_route_journal_output(
            raw_output, returncode=result.returncode,
            truncated=bool(getattr(result, "output_truncated", False)))
    except subprocess.TimeoutExpired:
        return "state=unavailable reason=journal-command-timeout"
    except Exception:
        return "state=unavailable reason=journal-command-unavailable"


def profile_route_failure_classification(operation: str) -> str:
    """Distinguish fixed-helper refusal from an SSH/application exit status."""
    if operation not in ("ssh", "tui"):
        return "invalid-operation"
    summary = profile_route_journal_diagnostic_summary()
    prefix = f"route_result[{operation}]="
    for line in summary.splitlines():
        if line.startswith(prefix):
            return line[len(prefix):]
    return "route-outcome-unavailable"


def append_profile_route_journal_diagnostic(lines: list[str]) -> None:
    lines.append("--- named-profile-ssh-tui-route-journal ---")
    lines.extend(profile_route_journal_diagnostic_summary().splitlines())


def _append_captured_command_diagnostic(lines: list[str], label: str,
                                        argv: list[str]) -> None:
    command = SINGLETON_CI.sanitize_diagnostic_output(
        json.dumps(argv, separators=(",", ":")))
    try:
        result = STAGE_REPORTING.run_process(
            argv, timeout=10, capture=True, stream=False, output_limit=16 * 1024)
        truncated = bool(getattr(result, "output_truncated", False))
        suffix = " truncated=true" if truncated else ""
        lines.append(f"--- {label} argv={command} exit={result.returncode}{suffix} ---")
        for stream in ("stdout", "stderr"):
            value = getattr(result, stream, None)
            if isinstance(value, bytes):
                value = value.decode("utf-8", "replace")
            safe = SINGLETON_CI.sanitize_diagnostic_output(value or "")
            lines.append(f"{stream}_begin")
            lines.append(safe[-8000:] if safe else "[empty]")
            lines.append(f"{stream}_end")
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as error:
        lines.append(f"--- {label} argv={command} unavailable={type(error).__name__} ---")


def _write_profile_diagnostic_artifact(artifact: pathlib.Path, payload: bytes) -> None:
    """Create one exclusive diagnostic artifact, retaining an earlier copy."""
    try:
        fd = os.open(artifact, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                     | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except FileExistsError:
        print("profile_diagnostics_artifact=retained first artifact", flush=True)
        return
    try:
        view = memoryview(payload)
        while view:
            count = os.write(fd, view)
            if count <= 0:
                raise OSError("diagnostic artifact write made no progress")
            view = view[count:]
        os.fchmod(fd, 0o600)
        os.fsync(fd)
    finally:
        os.close(fd)
    print(f"profile_diagnostics_artifact=created bytes={len(payload)}", flush=True)


def report_profile_startup_diagnostics(failure: BaseException | None = None) -> None:
    """Capture fixed, bounded, redacted profile evidence before cleanup."""
    failure_snapshots = _qualification_failure_snapshots(failure)
    failure_outcomes = _qualification_failure_outcomes(failure)
    selected_failure = failure_snapshots[-1] if failure_snapshots else None
    diagnostic_phase = (
        selected_failure.get("phase")
        if selected_failure is not None else PROFILE_QUALIFICATION_PHASE)
    if not isinstance(diagnostic_phase, str):
        diagnostic_phase = PROFILE_QUALIFICATION_PHASE
    lines: list[str] = [
        "named_profile_failure_diagnostics=BEGIN",
        f"profile_started={'true' if PROFILE_STARTED else 'false'}",
        f"qualification_phase={_diagnostic_text(diagnostic_phase, limit=256)}",
    ]
    priority_failure_lines: list[str] = []
    append_profile_route_journal_diagnostic(priority_failure_lines)
    try:
        groups = ",".join(str(group) for group in sorted(set(os.getgroups()))) or "-"
    except OSError:
        groups = "unavailable"
    lines.append(f"qualification_process_identity=uid:{os.getuid()} euid:{os.geteuid()} "
                 f"gid:{os.getgid()} egid:{os.getegid()} groups:{groups}")
    if failure is not None:
        message = SINGLETON_CI.sanitize_diagnostic_output(str(failure))
        message = message.replace("\r", " ").replace("\n", " ")[:512]
        lines.append(f"failure_type={type(failure).__name__}")
        lines.append(f"failure_message={message or '[empty]'}")
    append_profile_runtime_host_recheck(lines, phase=diagnostic_phase)
    append_qualification_failure_diagnostics(lines, failure_snapshots, failure_outcomes)
    append_last_command_diagnostics(lines)
    if not PROFILE_STARTED and failure is not None:
        lines.append("profile_startup_evidence=profile-not-started")
        append_pre_profile_diagnostics(lines)
    else:
        try:
            instance = CONTROL._instance(PROFILE_NAME, os.getuid(), os.environ["GITHUB_SHA"])
            selected_failure_unit = (
                selected_failure.get("unit") if selected_failure is not None else None)
            if (isinstance(selected_failure_unit, str)
                    and PROFILE_WORKSPACE_UNIT_RE.fullmatch(selected_failure_unit) is not None):
                diagnostic_workspace_unit = selected_failure_unit
            else:
                diagnostic_workspace_unit = instance.workspace_unit
            properties = (
                "Id,InvocationID,LoadState,ActiveState,SubState,Result,MainPID,ControlPID,ExecMainCode,"
                "ExecMainStatus,ExecMainStartTimestamp,ExecMainExitTimestamp,TimeoutStartUSec,"
                "TimeoutStopUSec,ExecStart,ExecStartPost,ExecStop,User,Group,SupplementaryGroups,"
                "FragmentPath,DropInPaths,NeedDaemonReload,"
                "RuntimeDirectory,RuntimeDirectoryMode,UMask,"
                "CapabilityBoundingSet,AmbientCapabilities,NoNewPrivileges,PrivateUsers,PrivateNetwork,"
                "ProtectSystem,ProtectHome,ProtectKernelTunables,ProtectKernelModules,"
                "ProtectControlGroups,RestrictSUIDSGID,LockPersonality,PrivateTmp,"
                "PrivateDevices,PrivateMounts,ReadOnlyPaths,ReadWritePaths,InaccessiblePaths,"
                "BindPaths,BindReadOnlyPaths,TemporaryFileSystem,RootDirectory,RootDirectoryStartOnly,RootImage,"
                "ProtectProc,ProcSubset,"
                "DevicePolicy,DeviceAllow,RestrictAddressFamilies"
            )
            append_qualification_failure_unit_diagnostics(
                lines, failure_snapshots, properties)
            workspace_invocation_id = None
            property_command = ["/usr/bin/systemctl", "show", "--no-pager",
                                f"--property={properties}", instance.vm_unit,
                                instance.proxy_unit, diagnostic_workspace_unit,
                                instance.metrics_unit]
            vm_invocation_id = None
            vm_main_outcome: str
            vm_outcome_lines: list[str]
            vm_unit_failed = False
            try:
                return_code, output, truncated = SINGLETON_CI.bounded_diagnostic_command(
                    property_command)
                vm_invocation_id = profile_unit_invocation_id_from_properties(
                    output, instance.vm_unit, returncode=return_code,
                    truncated=truncated)
                workspace_invocation_id = workspace_unit_invocation_id_from_properties(
                    output, diagnostic_workspace_unit, returncode=return_code,
                    truncated=truncated)
                vm_unit_failed = profile_unit_failed_in_properties(
                    output, instance.vm_unit, returncode=return_code,
                    truncated=truncated)
                vm_main_outcome = profile_unit_main_outcome_summary(
                    output, instance.vm_unit, vm_invocation_id,
                    label_prefix="profile_vm", returncode=return_code,
                    truncated=truncated)
                vm_outcome_lines = profile_unit_exec_outcome_summaries(
                    output, instance.vm_unit, vm_invocation_id,
                    label_prefix="profile_vm", returncode=return_code,
                    truncated=truncated)
                outcome_lines = workspace_unit_exec_outcome_summaries(
                    output, diagnostic_workspace_unit, workspace_invocation_id,
                    returncode=return_code, truncated=truncated)
                output = redact_workspace_identity_properties(output)
                output = SINGLETON_CI.sanitize_diagnostic_output(output)
                suffix = " truncated=true" if truncated else ""
                property_lines = [f"--- profile-unit-properties exit={return_code}{suffix} ---",
                                  output or "[no output]"]
            except (OSError, subprocess.SubprocessError, ValueError) as error:
                vm_main_outcome = profile_unit_main_outcome_summary(
                    "", instance.vm_unit, None, label_prefix="profile_vm",
                    returncode=None)
                vm_outcome_lines = profile_unit_exec_outcome_summaries(
                    "", instance.vm_unit, None, label_prefix="profile_vm",
                    returncode=None)
                outcome_lines = workspace_unit_exec_outcome_summaries(
                    "", diagnostic_workspace_unit, None, returncode=None)
                property_lines = [
                    f"--- profile-unit-properties unavailable ({type(error).__name__}) ---"]

            # Emit the extracted, allowlisted bootstrap failure before verbose
            # unit properties and configuration, without printing it a second time.
            if vm_unit_failed or vm_invocation_id is None:
                append_profile_unit_journal_diagnostic(
                    priority_failure_lines, instance.vm_unit, vm_invocation_id)
            else:
                priority_failure_lines.append("--- profile-vm-unit-journal ---")
                priority_failure_lines.append("state=omitted reason=vm-unit-not-failed")
            priority_failure_lines.append(vm_main_outcome)
            priority_failure_lines.extend(vm_outcome_lines)
            append_workspace_unit_journal_diagnostic(
                priority_failure_lines, diagnostic_workspace_unit, workspace_invocation_id)
            priority_failure_lines.extend(outcome_lines)
            lines.extend(property_lines)

            commands = (
                ("profile-loaded-unit-files", ["/usr/bin/systemctl", "cat", "--no-pager",
                 diagnostic_workspace_unit]),
                ("profile-virtiofs-root-manifest", ["/usr/bin/sudo", "-n", "/usr/bin/cat",
                 "/usr/lib/little-mester-vm/virtiofs-root/manifest.json"]),
                ("ssh-listener", ["/usr/bin/ss", "-ltnH", f"sport = :{instance.ssh_port}"]),
                ("proxy-listener", ["/usr/bin/ss", "-ltnH", f"sport = :{instance.proxy_port}"]),
                # Root-only metadata inspection is for failure evidence only;
                # profile service readiness remains the production socket gate.
                ("metrics-socket-ancestry", None),
            )
            for label, argv in commands:
                try:
                    if argv is None:
                        result = SINGLETON_CI._run_system_unit_helper(
                            "path-metadata", {"path": str(instance.metrics_socket)}, timeout=10)
                        return_code = result.returncode
                        output = result.stdout.decode("utf-8", "replace")
                        truncated = len(result.stdout) > SINGLETON_CI.DIAGNOSTIC_CAPTURE_LIMIT
                    else:
                        return_code, output, truncated = SINGLETON_CI.bounded_diagnostic_command(argv)
                    output = SINGLETON_CI.sanitize_diagnostic_output(output)
                    suffix = " truncated=true" if truncated else ""
                    lines.append(f"--- {label} exit={return_code}{suffix} ---")
                    lines.append(output or "[no output]")
                except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as error:
                    lines.append(f"--- {label} unavailable ({type(error).__name__}) ---")

            lines.append("--- system-journal ---")
            lines.append("state=omitted reason=raw-system-journal-disabled")
            append_kernel_journal_diagnostic(lines)

            try:
                evidence = profile_workspace_process_evidence(
                    instance, unit_name=diagnostic_workspace_unit,
                    record_proc_status=False)
                candidate_lines = profile_proc_candidate_diagnostic_lines_from_evidence(
                    evidence)
                if candidate_lines:
                    candidate_priority_lines = [
                        "--- profile-workspace-proc-candidate-diagnostics ---"]
                    candidate_priority_lines.extend(candidate_lines)
                    candidate_priority_lines.append(
                        "profile_workspace_proc_raw_candidate_reports="
                        "omitted reason=bounded-projection")
                    priority_failure_lines[0:0] = candidate_priority_lines
                lines.append("--- profile-workspace-process-evidence ---")
                report_evidence = profile_workspace_process_evidence_for_diagnostic_output(
                    evidence)
                lines.append(json.dumps(report_evidence, sort_keys=True, separators=(",", ":")))
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
                lines.append(f"--- profile-workspace-process-evidence unavailable ({type(error).__name__}) ---")
            try:
                lines.append("--- profile-workspace-socket-metadata ---")
                lines.append(json.dumps(profile_workspace_socket_evidence(instance),
                                        sort_keys=True, separators=(",", ":")))
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
                lines.append(f"--- profile-workspace-socket-metadata unavailable ({type(error).__name__}) ---")

            try:
                rc, raw_pid, truncated = SINGLETON_CI.bounded_diagnostic_command(
                    ["/usr/bin/systemctl", "show", "--property=MainPID", "--value", instance.vm_unit])
                pid_text = raw_pid.strip() if not truncated and rc == 0 else ""
                if re.fullmatch(r"[1-9][0-9]{0,8}", pid_text):
                    command = ["/usr/bin/sudo", "-n", "/usr/bin/python3", "-I",
                               str(CONTROL_HELPER), "service", "qmp-status", PROFILE_NAME, pid_text]
                    qmp_rc, qmp_output, qmp_truncated = SINGLETON_CI.bounded_diagnostic_command(command)
                    qmp_output = SINGLETON_CI.sanitize_diagnostic_output(qmp_output)
                    suffix = " truncated=true" if qmp_truncated else ""
                    lines.append(f"--- qmp-observation exit={qmp_rc}{suffix} ---")
                    lines.append(qmp_output or "[no output]")
                else:
                    lines.append("--- qmp-observation unavailable (no-live-mainpid) ---")
            except (OSError, subprocess.SubprocessError, ValueError) as error:
                lines.append(f"--- qmp-observation unavailable ({type(error).__name__}) ---")
        except (KeyError, OSError, RuntimeError, ValueError) as error:
            lines.append(f"profile-diagnostics-unavailable={type(error).__name__}")

    # Preserve the compact causal sections ahead of variable-size snapshots and
    # unit properties so the final bounded prefix cannot trim the failure detail.
    lines[3:3] = priority_failure_lines
    lines.append("named_profile_failure_diagnostics=END")
    payload = ("\n".join(lines) + "\n").encode("utf-8", errors="replace")
    payload_limit = PROFILE_DIAGNOSTIC_LIMIT - PROFILE_DIAGNOSTIC_STDOUT_FOOTER_RESERVE
    if len(payload) > payload_limit:
        marker = b"\n[artifact truncated]\n"
        payload = payload[:payload_limit - len(marker)] + marker
    print(payload.decode("utf-8", errors="replace"), end="", flush=True)
    runner_temp = os.environ.get("RUNNER_TEMP", "")
    if not runner_temp.startswith("/"):
        print("profile_diagnostics_artifact=unavailable (RUNNER_TEMP missing)", flush=True)
        return
    artifact = pathlib.Path(runner_temp) / PROFILE_DIAGNOSTIC_NAME
    try:
        _write_profile_diagnostic_artifact(artifact, payload)
    except (OSError, ValueError) as error:
        print(f"profile_diagnostics_artifact=unavailable ({type(error).__name__})", flush=True)


def qualify_workspace_services_only(first, workspace: pathlib.Path, sha: str,
                                    env: dict[str, str]) -> list[pathlib.Path]:
    """Two generated production services, no QEMU and no substitute FUSE backend."""
    global PROFILE_QUALIFICATION_PHASE, PROFILE_VERIFIED_SHUTDOWN_DURATION_MS
    owner_uid = os.getuid()
    PROFILE_QUALIFICATION_PHASE = "profile_workspace_services_peer_install"
    with profile_acceptance_stage("peer_profile_install", report_timing=False):
        install_result = run(
            [str(REPO / "lab"), "vm", "profile", "install", PROFILE_PEER_NAME],
            timeout=600, env=env, capture_diagnostics=True)
        record_profile_cleanup_identity(
            PROFILE_PEER_NAME, owner_uid, sha,
            fresh_install_output=install_result.stdout or "")
        _mapping, peer = load_qualification_instance(PROFILE_PEER_NAME, owner_uid, sha)
    peer_workspace = pathlib.Path(tempfile.mkdtemp(
        prefix="lm-profile-peer-workspace-", dir=os.environ.get("RUNNER_TEMP")))
    prepare_profile_workspace_for_unit_only(peer, peer_workspace, REPO)
    _mapping, peer = load_qualification_instance(PROFILE_PEER_NAME, owner_uid, sha)
    run(["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "start", peer.workspace_unit],
        timeout=60, capture_diagnostics=True)
    PROFILE_QUALIFICATION_PHASE = "profile_workspace_services_confinement"
    observations = [verify_profile_workspace_service(instance, owner_uid, path)
                    for instance, path in ((first, workspace), (peer, peer_workspace))]
    daemons = [item["process"]["main"] for item in observations]
    require(daemons[0]["effective_uid"] != daemons[1]["effective_uid"]
            and daemons[0]["effective_gid"] != daemons[1]["effective_gid"],
            "two live workspace services reused a service identity")
    require(all(daemons[0]["namespaces"][name] != daemons[1]["namespaces"][name]
                for name in ("user", "mnt", "pid", "net")),
            "two live workspace services share an isolation namespace")
    for instance in (first, peer):
        for unit in (instance.vm_unit, instance.proxy_unit, instance.metrics_unit):
            state = SINGLETON_CI.service_state(unit)
            require(state.get("ActiveState") in ("inactive", "failed") and state.get("MainPID") == "0",
                    "workspace-only qualification unexpectedly started a VM or auxiliary service")
        require(len(verify_private_artifacts_exist(instance, workspace_only=True)) == 11,
                "workspace-only peer denial fixture is incomplete")
    markers = [create_workspace_marker(path, name=instance.name, owner_uid=owner_uid)
               for instance, path in ((first, workspace), (peer, peer_workspace))]
    for index, (instance, target) in enumerate(((first, peer), (peer, first))):
        proc_status = probe_service_namespace(
            instance, "workspace", target, workspace_marker=markers[index],
            peer_pid=daemons[1-index]["pid"], workspace_only=True)
        require(proc_status == "accepted",
                "workspace-services-only process security probes must complete without uncertainty")
    require_public_unbootstrap_refusal_while_active((first, peer))

    # Exercise the unchanged-assignment failed-start barrier, not a synthetic
    # supervisor. The next preparation must prove the old cgroup empty before
    # stale socket cleanup, reset-failed, and restarting the actual service.
    PROFILE_QUALIFICATION_PHASE = "profile_workspace_services_failed_restart"
    old_pid = daemons[0]["pid"]
    run(["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "kill", "--kill-whom=all",
         "--signal=SIGKILL", first.workspace_unit], timeout=20, capture_diagnostics=True)
    prepare_profile_workspace_for_unit_only(first, workspace, REPO)
    run(["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "start", first.workspace_unit],
        timeout=60, capture_diagnostics=True)
    restarted = verify_profile_workspace_service(first, owner_uid, workspace)
    require(restarted["process"]["main"]["pid"] != old_pid
            and SINGLETON_CI.protected_path_lstat(pathlib.Path("/proc") / str(old_pid)) is None,
            "failed workspace restart retained its old process")

    PROFILE_QUALIFICATION_PHASE = "profile_workspace_services_reassignment"
    replacement = pathlib.Path(tempfile.mkdtemp(
        prefix="lm-profile-reassigned-workspace-", dir=os.environ.get("RUNNER_TEMP")))
    replaced_pid = restarted["process"]["main"]["pid"]
    # This invokes the production assignment commit under its real lifecycle
    # leases while the old export is live. Publication must wait for revocation.
    prepare_profile_workspace_for_unit_only(first, replacement, REPO, reassign=True)
    _mapping, reassigned = load_qualification_instance(PROFILE_NAME, owner_uid, sha)
    require(reassigned.workspace_path == replacement
            and SINGLETON_CI.protected_path_lstat(pathlib.Path("/proc") / str(replaced_pid)) is None,
            "workspace assignment changed before its old process was gone")
    run(["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "start", reassigned.workspace_unit],
        timeout=60, capture_diagnostics=True)
    verify_profile_workspace_service(reassigned, owner_uid, replacement)
    require(SINGLETON_CI.service_state(peer.workspace_unit).get("MainPID") == str(daemons[1]["pid"]),
            "reassigning one workspace disturbed the peer service")
    require((workspace / markers[0][0]).read_text() == markers[0][1]
            and (peer_workspace / markers[1][0]).read_text() == markers[1][1],
            "restart or reassignment modified an old/peer host workspace")
    shutdown_started = time.monotonic()
    for instance, path in ((reassigned, replacement), (peer, peer_workspace)):
        cleanup_profile(
            owner_uid, sha, name=instance.name,
            expected_identity=registered_profile_cleanup_identity(
                instance.name, owner_uid, sha))
        # Reuse the production restart barrier for strict inactive/MainPID0,
        # no-job and recursive-cgroup-empty postconditions after final down.
        prepare_profile_workspace_for_unit_only(instance, path, REPO)
        require(SINGLETON_CI.service_state(instance.workspace_unit).get("ActiveState") == "inactive"
                and SINGLETON_CI.protected_path_lstat(instance.workspace_socket) is None,
                "workspace-only cleanup left an active service or socket")
    PROFILE_VERIFIED_SHUTDOWN_DURATION_MS = max(
        0, round((time.monotonic() - shutdown_started) * 1000))
    require(finalize_proc_security("workspace-services-only"),
            "workspace-services proc security checks were incomplete or did not pass")
    print("named_profile_workspace_services_qualification=PASS production_services=2 "
          "qemu_started=false guest_requests=false peer_denial=true proc_parent_escape=blocked "
          "proc_magic_links=confined proc_write_open=blocked "
          "failed_restart=true reassignment=true cleanup=true", flush=True)
    return [workspace, peer_workspace, replacement]


def qualification(*, service_only: bool = False) -> None:
    global PROFILE_JOURNAL_CURSOR, PROFILE_QUALIFICATION_PHASE, PROFILE_STARTED
    global PROFILE_JOB_MODE
    PROFILE_JOB_MODE = "workspace-services-only" if service_only else "named-profile"
    preflight_started = time.monotonic()
    PROFILE_QUALIFICATION_PHASE = Stage.PROFILE_PREFLIGHT.value
    if not service_only:
        assert_kvm()
    sha = os.environ.get("GITHUB_SHA", "")
    require(SHA_RE.fullmatch(sha) is not None, "GITHUB_SHA must be a complete lowercase commit SHA")
    source_sha = os.environ.get("LM_CI_SOURCE_HEAD_SHA", sha)
    require(SHA_RE.fullmatch(source_sha) is not None,
            "source-head SHA must be a complete lowercase commit SHA")
    os.environ.setdefault("LM_CI_SOURCE_HEAD_SHA", source_sha)
    print(f"profile_candidate_provenance=candidate_sha:{sha} source_head_sha:{source_sha}",
          flush=True)
    owner_uid = os.getuid()
    owner = pwd.getpwuid(owner_uid)
    candidate = CI_INSTALL_PARENT / sha
    instance = CONTROL._instance(PROFILE_NAME, owner_uid, sha)
    peer_instance = CONTROL._instance(PROFILE_PEER_NAME, owner_uid, sha)
    guest_local_instance = CONTROL._instance(
        PROFILE_GUEST_LOCAL_NAME, owner_uid, sha, workspace_mode="guest-local")

    paths = (
        TRUST_KEY, OWNER_RECORD, CONTROL_HELPER, CONTROL_SUDOERS,
        pathlib.Path("/etc/little-mester-vm-development"),
        CONTROL.PROFILE_VIRTIOFS_ROOT_RECIPE, CONTROL.PROFILE_VIRTIOFS_ROOT,
        pathlib.Path("/etc/little-mester-vm/profiles"),
        pathlib.Path("/var/lib/little-mester-vm/profiles"),
        pathlib.Path("/run/little-mester-vm-profiles"),
        pathlib.Path("/etc/little-mester-vm/profiles") / PROFILE_NAME,
        pathlib.Path("/var/lib/little-mester-vm/profiles") / PROFILE_NAME,
        pathlib.Path("/run/little-mester-vm-profiles") / PROFILE_NAME,
        pathlib.Path("/etc/systemd/system") / instance.vm_unit,
        pathlib.Path("/etc/systemd/system") / instance.proxy_unit,
        pathlib.Path("/etc/systemd/system") / instance.workspace_unit,
        pathlib.Path("/etc/systemd/system") / instance.metrics_unit,
        instance.workspace_dropin,
        pathlib.Path("/etc/little-mester-vm/profiles") / PROFILE_PEER_NAME,
        pathlib.Path("/var/lib/little-mester-vm/profiles") / PROFILE_PEER_NAME,
        pathlib.Path("/run/little-mester-vm-profiles") / PROFILE_PEER_NAME,
        pathlib.Path("/etc/systemd/system") / peer_instance.vm_unit,
        pathlib.Path("/etc/systemd/system") / peer_instance.proxy_unit,
        pathlib.Path("/etc/systemd/system") / peer_instance.workspace_unit,
        pathlib.Path("/etc/systemd/system") / peer_instance.metrics_unit,
        peer_instance.workspace_dropin,
        pathlib.Path("/etc/little-mester-vm/profiles") / PROFILE_GUEST_LOCAL_NAME,
        pathlib.Path("/var/lib/little-mester-vm/profiles") / PROFILE_GUEST_LOCAL_NAME,
        pathlib.Path("/run/little-mester-vm-profiles") / PROFILE_GUEST_LOCAL_NAME,
        pathlib.Path("/etc/systemd/system") / guest_local_instance.vm_unit,
        pathlib.Path("/etc/systemd/system") / guest_local_instance.proxy_unit,
        pathlib.Path("/etc/systemd/system") / guest_local_instance.workspace_unit,
        pathlib.Path("/etc/systemd/system") / guest_local_instance.metrics_unit,
        guest_local_instance.workspace_dropin,
        pathlib.Path("/var/lib/little-mester-vm/bases") / "28e6cfe70a195c262710462f8047639f7948b48adcb4a3f1417fe1a53850ab6d",
    )
    for path in paths:
        assert_absent(path)
    assert_absent(candidate)
    for username in (instance.vm_user, instance.proxy_user, instance.workspace_user,
                      peer_instance.vm_user, peer_instance.proxy_user, peer_instance.workspace_user,
                      guest_local_instance.vm_user, guest_local_instance.proxy_user,
                      guest_local_instance.workspace_user):
        try:
            pwd.getpwnam(username)
        except KeyError:
            pass
        else:
            raise RuntimeError(f"preserving pre-existing disposable service account: {username}")
        try:
            __import__("grp").getgrnam(username)
        except KeyError:
            pass
        else:
            raise RuntimeError(f"preserving pre-existing disposable service group: {username}")

    begin_profile_cleanup_receipt(owner_uid, sha)
    record_profile_stage(
        "preflight", "PASS", reason="hosted runner, candidate identity, and disposable targets verified",
        duration_ms=max(0, round((time.monotonic() - preflight_started) * 1000)))
    capture_profile_journal_cursor()
    stage_clock: dict[str, tuple[float, object]] = {}
    stage_refs = {
        "profile_signature": Stage.PROFILE_SIGNATURE,
        "candidate_install": Stage.PROFILE_CANDIDATE_INSTALL,
        "host_enrollment": Stage.PROFILE_HOST_ENROLLMENT,
        "profile_control_install": Stage.PROFILE_CONTROL_INSTALL,
    }
    stage_phases = {
        "profile_signature": Stage.PROFILE_SIGNATURE.value,
        "candidate_install": Stage.PROFILE_CANDIDATE_INSTALL.value,
        "host_enrollment": Stage.PROFILE_HOST_ENROLLMENT.value,
        "profile_control_install": Stage.PROFILE_CONTROL_INSTALL.value,
    }

    def bootstrap_stage(name: str, status: str) -> None:
        global PROFILE_QUALIFICATION_PHASE
        if status == "START":
            PROFILE_QUALIFICATION_PHASE = stage_phases[name]
            timer = STAGE_REPORTING.StageTimer()
            started = time.monotonic()
            try:
                timer.start_stage(stage_refs[name])
            except BaseException:
                timer = None
            stage_clock[name] = (started, timer)
            return
        started, timer = stage_clock.pop(name, (time.monotonic(), None))
        duration = max(0, round((time.monotonic() - started) * 1000))
        if timer is not None:
            try:
                timer.end_stage(stage_refs[name], started, status)
            except BaseException:
                pass
        record_profile_stage(
            name, status,
            reason=("signed bootstrap stage completed" if status == "PASS"
                    else "signed bootstrap stage failed; preserve root staging and diagnostics"),
            duration_ms=duration)

    PROFILE_QUALIFICATION_PHASE = Stage.PROFILE_SIGNATURE.value
    require(PROFILE_BOOTSTRAP._validate_commit(REPO) == sha,
            "public bootstrap candidate differs from the hosted qualification SHA")
    try:
        qualify_public_historical_control_installation()
        PROFILE_QUALIFICATION_PHASE = Stage.PROFILE_SIGNATURE.value
        run_public_cli_approved(
            ["bootstrap"], timeout=1800, required_confirmation="bootstrap",
            stage_callback=bootstrap_stage)
    except BaseException as error:
        if not PROFILE_SUMMARY_STAGES.get("profile_signature"):
            record_profile_stage(
                "profile_signature", "FAIL",
                reason=f"public bootstrap failed ({type(error).__name__})")
        raise
    local_trust = SINGLETON_CI.protected_file_bytes(TRUST_KEY, limit=4096)
    with tempfile.NamedTemporaryFile(prefix="lm-profile-public-trust-") as trust_file:
        trust_file.write(local_trust)
        trust_file.flush()
        trusted_fingerprint = PROFILE_BOOTSTRAP.fingerprint(pathlib.Path(trust_file.name))
    identity_metadata = run([
        "/usr/bin/sudo", "-n", "/usr/bin/stat", "--format=%u:%g:%a:%F", "--",
        "/etc/little-mester-vm-development",
        "/etc/little-mester-vm-development/profile-control-ed25519.pem"],
        timeout=15, capture_diagnostics=True).stdout.splitlines()
    require(identity_metadata == ["0:0:700:directory", "0:0:600:regular file"],
            "host-local signing identity is not protected by root-only ownership and modes")
    run_public_cli_approved(
        ["bootstrap"], timeout=1800, required_confirmation="bootstrap")
    require(SINGLETON_CI.protected_file_bytes(TRUST_KEY, limit=4096) == local_trust,
            "idempotent public bootstrap changed enrolled local development trust")
    candidate_info = SINGLETON_CI.protected_path_lstat(candidate)
    require(candidate_info is not None and stat.S_ISDIR(candidate_info["mode"])
            and candidate_info["uid"] == 0 and candidate_info["gid"] == 0
            and stat.S_IMODE(candidate_info["mode"]) == 0o755,
            "signed production bootstrap did not publish the protected pinned runtime")
    verify_profile_host_preparation()
    assert_absent(pathlib.Path("/usr/lib/little-mester-vm/parent-provision.py"))
    print(f"profile_candidate_install=PASS sha={sha} owner={owner.pw_name}", flush=True)
    print("profile_host_enrollment=PASS installer=production-vm-system-install", flush=True)
    print("profile_control_signature=PASS signer=root-only-host-local-development-identity "
          f"fingerprint={trusted_fingerprint}",
          flush=True)
    print("profile_control_install=PASS installer=production-signed-control-transaction", flush=True)
    # sudo initializes supplementary groups from the newly enrolled account.
    # Run the entire remaining qualification (including Python GID fixtures) in
    # that real owner credential context, not just individual owner commands.
    preserve_environment = ",".join(PROFILE_ENROLLED_PRESERVE_ENV)
    with tempfile.TemporaryDirectory(
            prefix="lm-profile-stage-report-", dir=os.environ.get("RUNNER_TEMP")) as raw_report_dir:
        stage_report_path = pathlib.Path(raw_report_dir) / "profile-stage-report.json"
        enrolled_mode = _enrolled_qualification_mode(
            service_only=service_only, stage_report_path=stage_report_path)
        enrolled_error = None
        result = None
        with gha_group("Enrolled workspace/profile qualification"):
            try:
                # Leave room for earlier qualification and the populated-store
                # update's nested start/update/stop bounds. TERM gives the
                # enrolled process time to publish its stage handoff.
                result = run(["/usr/bin/sudo", "-n", "-u", owner.pw_name,
                              f"--preserve-env={preserve_environment}",
                              "/usr/bin/python3", str(pathlib.Path(__file__).resolve()),
                              *enrolled_mode], timeout=1800, check=False,
                             capture_diagnostics=True, kill_after=5)
            except (OSError, subprocess.SubprocessError) as error:
                enrolled_error = error
        try:
            _merge_stage_report(stage_report_path)
        except (OSError, ValueError, json.JSONDecodeError) as error:
            record_profile_stage(
                "workspace_services" if service_only else "profile_functional",
                "FAIL",
                reason=(f"qualification stage report unavailable "
                        f"({type(error).__name__}); nested result "
                        f"{'unknown' if result is None else result.returncode}"),
                duration_ms=None)
            if "proc_security" not in PROFILE_SUMMARY_STAGES:
                record_profile_stage(
                    "proc_security", "NOT RUN",
                    reason="proc security outcome unavailable because the enrolled stage report could not be read",
                    duration_ms=None)
            print(f"profile_stage_report=unavailable ({type(error).__name__})",
                  file=sys.stderr, flush=True)
            if enrolled_error is None:
                enrolled_error = RuntimeError("enrolled qualification stage report was unavailable")
        if enrolled_error is not None:
            record_profile_stage(
                "workspace_services" if service_only else "profile_functional",
                "FAIL",
                reason=(f"enrolled qualification did not complete "
                        f"({type(enrolled_error).__name__})"),
                duration_ms=None)
            raise RuntimeError(
                f"enrolled profile qualification did not complete "
                f"({type(enrolled_error).__name__})") from enrolled_error
        require(result.returncode == 0,
                f"enrolled profile qualification returned {result.returncode}")


def _enrolled_qualification_mode(
        *, service_only: bool, stage_report_path: pathlib.Path) -> list[str]:
    mode = "--enrolled-workspace-services" if service_only else "--enrolled-profile"
    return [mode, "--stage-report", str(stage_report_path)]


def shutdown_profile_qualification(
        instance, peer_instance, workspace_marker: pathlib.Path, workspace_token: str,
        mapping_path: pathlib.Path, env: dict[str, str], run_sha: str) -> None:
    """Stop both exact fixtures and verify retained persistent state before reporting."""
    global PROFILE_STARTED, PROFILE_VERIFIED_SHUTDOWN_DURATION_MS
    verified_shutdown_started = time.monotonic()
    timed_run(Stage.PROFILE_GRACEFUL_SHUTDOWN,
              [str(REPO / "lab"), "vm", "profile", "down", PROFILE_PEER_NAME],
              timeout=90, env=profile_cleanup_env(
                  env, PROFILE_PEER_NAME, peer_instance.owner_uid, run_sha),
              progress=_profile_shutdown_progress(peer_instance))
    peer_states = [SINGLETON_CI.service_state(unit).get("ActiveState")
                   for unit in (peer_instance.vm_unit, peer_instance.proxy_unit,
                                peer_instance.workspace_unit, peer_instance.metrics_unit)]
    require(all(state in ("inactive", "failed") for state in peer_states),
            f"peer profile did not stop independently: {peer_states}")
    require(SINGLETON_CI.service_state(instance.vm_unit).get("ActiveState") == "active",
            "stopping the peer profile affected the first profile VM")
    profile_guest_exec(
        instance, SYSTEM_ACCEPTANCE.host_metrics_contract_command(),
        phase="profile_guest_metrics_after_peer_down")
    print("profile_peer_down=PASS primary_vm_remained_active=true persistent_state=retained",
          flush=True)

    timed_run(Stage.PROFILE_GRACEFUL_SHUTDOWN,
              [str(REPO / "lab"), "vm", "profile", "down", PROFILE_NAME],
              timeout=90, env=profile_cleanup_env(
                  env, PROFILE_NAME, instance.owner_uid, run_sha),
              progress=_profile_shutdown_progress(instance))
    states = [SINGLETON_CI.service_state(unit).get("ActiveState")
              for unit in (instance.vm_unit, instance.proxy_unit,
                           instance.workspace_unit, instance.metrics_unit)]
    require(all(state in ("inactive", "failed") for state in states),
            f"profile services did not stop cleanly: {states}")
    persistent_files = (instance.disk, instance.seed, mapping_path)
    for path in persistent_files:
        info = SINGLETON_CI.protected_path_lstat(path)
        require(info is not None and stat.S_ISREG(info["mode"]),
                f"profile down removed or changed persistent file: {path.name}")
    require(SINGLETON_CI.protected_path_lstat(instance.proxy_port_file) is None,
            "profile proxy port marker remained after down")
    require(SINGLETON_CI.protected_path_lstat(instance.workspace_socket) is None
            and SINGLETON_CI.protected_path_lstat(
                pathlib.Path(str(instance.workspace_socket) + ".pid")) is None
            and SINGLETON_CI.protected_path_lstat(instance.qmp_socket) is None
            and SINGLETON_CI.protected_path_lstat(instance.metrics_socket) is None,
            "profile workspace socket/pid or QMP socket remained after down")
    PROFILE_VERIFIED_SHUTDOWN_DURATION_MS = max(
        0, round((time.monotonic() - verified_shutdown_started) * 1000))
    PROFILE_STARTED = False
    workspace_retained = False
    try:
        evidence = profile_workspace_host_file_evidence(workspace_marker)
        profile_workspace_require_file_security(
            "workspace-marker-after-profile-down", evidence, None,
            owner_uid=instance.owner_uid,
            owner_gid=pwd.getpwuid(instance.owner_uid).pw_gid, mode=0o600)
        workspace_retained = (
            not evidence["content_truncated"]
            and base64.b64decode(evidence["content_b64"], validate=True)
            == ("guest-workspace-" + workspace_token).encode("ascii"))
    except (ProfileWorkspaceCoherenceError, OSError):
        workspace_retained = False
    if not workspace_retained:
        record_profile_stage(
            "workspace_persistence", "FAIL",
            reason="guest-originated workspace marker was not retained unchanged after profile down",
            duration_ms=max(0, round((time.monotonic() - verified_shutdown_started) * 1000)))
    print("profile_down=PASS all_units_stopped=true persistent_disk_seed=true "
          f"workspace_marker_retained={str(workspace_retained).lower()}", flush=True)


def qualify_public_historical_control_installation() -> None:
    """Persist the real d4 schema-2 generation via its public signed bootstrap."""
    global PROFILE_QUALIFICATION_PHASE
    worktree_parent = tempfile.TemporaryDirectory(
        prefix="lm-profile-historical-control-", dir=os.environ.get("RUNNER_TEMP"))
    legacy_checkout = pathlib.Path(worktree_parent.name) / "historical"
    worktree_added = False
    try:
        PROFILE_QUALIFICATION_PHASE = Stage.PROFILE_CONTROL_INSTALL.value
        run(["/usr/bin/git", "-C", str(REPO), "worktree", "add", "--detach",
             str(legacy_checkout), PROFILE_CONTROL_RECOVERY_BASE_SHA], timeout=60)
        worktree_added = True
        historical_head = run(
            ["/usr/bin/git", "-C", str(legacy_checkout), "rev-parse", "--verify",
             "HEAD^{commit}"], timeout=30, capture_diagnostics=True).stdout.strip()
        require(historical_head == PROFILE_CONTROL_RECOVERY_BASE_SHA,
                "historical public bootstrap checkout differs from its exact pinned commit")
        run_public_cli_approved(
            ["bootstrap"], timeout=1800, required_confirmation="bootstrap",
            lab_path=legacy_checkout / "lab")

        helper_bytes = SINGLETON_CI.protected_file_bytes(CONTROL_HELPER, limit=4 * 1024 * 1024)
        expected_helper = subprocess.run(
            ["/usr/bin/git", "-C", str(REPO), "show",
             f"{PROFILE_CONTROL_RECOVERY_BASE_SHA}:lib/vm/profile-control.py"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=30, check=False)
        require(expected_helper.returncode == 0 and helper_bytes == expected_helper.stdout,
                "public historical bootstrap did not install the exact d4 helper")

        manifest_path = pathlib.Path("/usr/libexec/little-mester-vm/control-manifest.json")
        manifest_bytes = SINGLETON_CI.protected_file_bytes(manifest_path, limit=16 * 1024)
        manifest = json.loads(
            manifest_bytes, object_pairs_hook=PROFILE_INSTALLER._unique_json_pairs)
        require(type(manifest) is dict and manifest.get("schema_version") == 2
                and type(manifest.get("assets")) is dict,
                "historical public bootstrap did not persist a schema-2 asset inventory")
        receipt_id = manifest.get("receipt")
        require(isinstance(receipt_id, str) and re.fullmatch(r"[0-9a-f]{32}", receipt_id),
                "historical public bootstrap persisted an invalid receipt identity")
        receipt_path = pathlib.Path(
            "/var/lib/little-mester-vm-control-transactions") / f"{receipt_id}.json"
        receipt_payload = SINGLETON_CI.protected_file_bytes(receipt_path, limit=4 * 1024 * 1024)
        receipt = json.loads(
            receipt_payload, object_pairs_hook=PROFILE_INSTALLER._unique_json_pairs)
        require(PROFILE_INSTALLER._control_canonical(receipt) == receipt_payload,
                "historical installation receipt is not canonically encoded")
        receipt_body = PROFILE_INSTALLER._control_verify_seal(receipt)
        receipt_rows = PROFILE_INSTALLER._control_receipt_rows(
            receipt_body, receipt_path=receipt_path)
        current_paths = {
            str(path) for path in PROFILE_INSTALLER._fixed_control_target_paths()
            if path != PROFILE_INSTALLER.PROFILE_CONTROL_MANIFEST
        }
        newly_protected = {
            str(PROFILE_INSTALLER.PROFILE_CONTROL_BUNDLE_FILES[relative][0])
            for relative in PROFILE_INSTALLER.PROFILE_CONTROL_BUNDLE_ADDITIONS_AFTER_LEGACY_RECEIPTS
        }
        historical_paths = set(manifest["assets"])
        expected_historical_paths = current_paths - newly_protected
        manifest_path_text = str(manifest_path)
        require(receipt_body.get("operation") == "bootstrap"
                and receipt_body.get("phase") == "committed"
                and receipt_body.get("candidate_sha") == PROFILE_CONTROL_RECOVERY_BASE_SHA
                and historical_paths == expected_historical_paths
                and set(receipt_rows) == historical_paths | {manifest_path_text}
                and base64.b64decode(
                    receipt_rows[manifest_path_text]["payload"], validate=True) == manifest_bytes,
                "persisted historical receipt does not bind the exact d4 manifest inventory")
        receipt_assets = {
            path: {"mode": row["mode"], "size": row["size"], "sha256": row["sha256"]}
            for path, row in receipt_rows.items() if path != manifest_path_text
        }
        require(manifest["assets"] == receipt_assets,
                "historical manifest protected assets differ from their committed receipt")
        print("profile_control_historical_receipt=PASS public_bootstrap=true schema=2 "
              "exact_inventory=true committed_receipt=true", flush=True)
    finally:
        if worktree_added:
            run(["/usr/bin/git", "-C", str(REPO), "worktree", "remove", "--force",
                 str(legacy_checkout)], timeout=60, check=False)
        worktree_parent.cleanup()


def qualify_profile_control_recovery(
        instance, env: dict[str, str], workspace_marker: pathlib.Path | None,
        workspace_token: str | None, *, run_sha: str, mcp_ticket_store: str,
        mcp_marker: str) -> tuple[int, str]:
    """Reuse control-recovery boots to seed and validate the populated MCP store."""
    global PROFILE_STARTED, PROFILE_QUALIFICATION_PHASE
    current_helper = (REPO / "lib/vm/profile-control.py").read_bytes()
    trusted_helper_digest = hashlib.sha256(current_helper).hexdigest()
    trusted_core_digest: str | None = None
    trusted_instance_digest: str | None = None
    unit_names = CONTROL._profile_unit_names(instance)
    mapping_path = pathlib.Path("/etc/little-mester-vm/profiles") / instance.name / "profile.json"
    mapping_before = json.loads(
        SINGLETON_CI.protected_file_bytes(mapping_path, limit=1024 * 1024))
    disk_before = SINGLETON_CI.protected_path_lstat(instance.disk)
    recovery_disk_marker: tuple[str, str] | None = None
    ticket_number: int | None = None
    store_digest_before: str | None = None
    require(disk_before is not None and stat.S_ISREG(disk_before["mode"]),
            "recovery fixture has no protected profile disk")

    def stop_with_receipt_under_profile_lock(
            identity: dict, *, terminal_only: bool = False,
            manifest_only: bool = False) -> dict | None:
        """Use pinned installed code to stop, or verified source for read-only proof."""
        script = textwrap.dedent("""\
            import fcntl
            import hashlib
            import json
            import os
            import pathlib
            import re
            import stat
            import subprocess
            import sys
            import tempfile
            import time
            import types

            helper_path = pathlib.Path(sys.argv[1])
            expected_digest = sys.argv[2]
            mode = sys.argv[3]
            name = sys.argv[4]
            owner_uid = int(sys.argv[5])
            identity = json.loads(sys.argv[6])
            source_helper_path = pathlib.Path(sys.argv[7])
            source_core_path = pathlib.Path(sys.argv[8])
            source_instance_path = pathlib.Path(sys.argv[9])
            expected_core_digest = sys.argv[10]
            expected_instance_digest = sys.argv[11]
            installed_core_path = pathlib.Path(sys.argv[12])
            installed_instance_path = pathlib.Path(sys.argv[13])
            if os.geteuid() != 0:
                raise SystemExit("receipt-bound recovery proof must run as root")
            if mode not in ("stop", "terminal", "manifest"):
                raise SystemExit("receipt-bound recovery mode is invalid")

            def take_maintenance_lock():
                directory_flags = (
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
                run_fd = os.open("/run", directory_flags)
                control_fd = -1
                maintenance_fd = -1
                try:
                    run_info = os.fstat(run_fd)
                    if (not stat.S_ISDIR(run_info.st_mode) or run_info.st_uid != 0
                            or stat.S_IMODE(run_info.st_mode) & 0o022):
                        raise SystemExit("control lock parent has unsafe metadata")
                    control_fd = os.open(
                        "little-mester-vm-control", directory_flags, dir_fd=run_fd)
                    control_info = os.fstat(control_fd)
                    current_control = os.stat(
                        "little-mester-vm-control", dir_fd=run_fd,
                        follow_symlinks=False)
                    if (not stat.S_ISDIR(control_info.st_mode)
                            or control_info.st_uid != 0 or control_info.st_gid != 0
                            or stat.S_IMODE(control_info.st_mode) != 0o755
                            or (current_control.st_dev, current_control.st_ino)
                            != (control_info.st_dev, control_info.st_ino)):
                        raise SystemExit("control lock directory has unsafe metadata")
                    maintenance_fd = os.open(
                        "maintenance.lock", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                        dir_fd=control_fd)
                    lock_info = os.fstat(maintenance_fd)
                    current_lock = os.stat(
                        "maintenance.lock", dir_fd=control_fd, follow_symlinks=False)
                    if (not stat.S_ISREG(lock_info.st_mode)
                            or lock_info.st_uid != 0 or lock_info.st_gid != 0
                            or stat.S_IMODE(lock_info.st_mode) != 0o600
                            or lock_info.st_nlink != 1 or lock_info.st_size != 0
                            or (current_lock.st_dev, current_lock.st_ino)
                            != (lock_info.st_dev, lock_info.st_ino)):
                        raise SystemExit("control maintenance lock has unsafe metadata")
                    result = maintenance_fd
                    maintenance_fd = -1
                finally:
                    if maintenance_fd >= 0:
                        os.close(maintenance_fd)
                    if control_fd >= 0:
                        os.close(control_fd)
                    os.close(run_fd)
                try:
                    fcntl.flock(result, fcntl.LOCK_SH)
                except BaseException:
                    os.close(result)
                    raise
                return result

            def read_verified_source(path, digest, *, installed_mode=None):
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
                try:
                    before = os.fstat(fd)
                    if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                            or before.st_size > 4 * 1024 * 1024):
                        raise SystemExit("recovery proof code has unsafe metadata")
                    if (installed_mode is not None and
                            (before.st_uid != 0 or before.st_gid != 0
                             or stat.S_IMODE(before.st_mode) != installed_mode)):
                        raise SystemExit("installed recovery asset has unsafe protected metadata")
                    chunks = []
                    remaining = 4 * 1024 * 1024 + 1
                    while remaining:
                        block = os.read(fd, min(65536, remaining))
                        if not block:
                            break
                        chunks.append(block)
                        remaining -= len(block)
                    payload = b"".join(chunks)
                    after = os.fstat(fd)
                    current = os.stat(path, follow_symlinks=False)
                    if ((after.st_dev, after.st_ino, after.st_size)
                            != (before.st_dev, before.st_ino, before.st_size)
                            or (current.st_dev, current.st_ino, current.st_size)
                            != (before.st_dev, before.st_ino, before.st_size)):
                        raise SystemExit("recovery proof code changed while opening")
                    if hashlib.sha256(payload).hexdigest() != digest:
                        raise SystemExit("recovery proof code digest differs from its verified identity")
                    return payload
                finally:
                    os.close(fd)

            maintenance_fd = take_maintenance_lock()
            source_bundle = None
            try:
                if mode == "manifest":
                    payload = read_verified_source(
                        helper_path, expected_digest, installed_mode=0o755)
                    payload_path = helper_path
                else:
                    if (not re.fullmatch(r"[0-9a-f]{64}", expected_core_digest)
                            or not re.fullmatch(r"[0-9a-f]{64}", expected_instance_digest)):
                        raise SystemExit("terminal proof dependency identities are unavailable")
                    if mode == "stop":
                        helper_payload = read_verified_source(
                            helper_path, expected_digest, installed_mode=0o755)
                        core_payload = read_verified_source(
                            installed_core_path, expected_core_digest, installed_mode=0o644)
                        instance_payload = read_verified_source(
                            installed_instance_path, expected_instance_digest,
                            installed_mode=0o644)
                    else:
                        helper_payload = read_verified_source(
                            source_helper_path, expected_digest)
                        core_payload = read_verified_source(
                            source_core_path, expected_core_digest)
                        instance_payload = read_verified_source(
                            source_instance_path, expected_instance_digest)
                    source_bundle = tempfile.TemporaryDirectory(
                        prefix="lm-profile-terminal-proof-", dir="/run")
                    bundle_root = pathlib.Path(source_bundle.name)

                    def install_bundle_file(filename, content):
                        target = bundle_root / filename
                        fd = os.open(
                            target, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                            | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
                        try:
                            view = memoryview(content)
                            while view:
                                count = os.write(fd, view)
                                if count <= 0:
                                    raise SystemExit("verified proof bundle write made no progress")
                                view = view[count:]
                            os.fsync(fd)
                        finally:
                            os.close(fd)

                    install_bundle_file("profile-control.py", helper_payload)
                    install_bundle_file("profile-control-core.py", core_payload)
                    install_bundle_file("vm-instance.py", instance_payload)
                    payload = helper_payload
                    payload_path = bundle_root / "profile-control.py"
                control = types.ModuleType("lm_ci_receipt_locked_profile_control")
                control.__file__ = str(payload_path)
                sys.modules[control.__name__] = control
                exec(compile(payload, str(payload_path), "exec"), control.__dict__)
                if mode == "manifest":
                    verified_manifest = control._verify_control_manifest(required=True)
                if mode == "manifest":
                    print(json.dumps({
                        "helper_sha256": verified_manifest["helper"]["sha256"],
                        "core_sha256": verified_manifest["assets"][
                            str(control.PROFILE_CONTROL_CORE)]["sha256"],
                        "instance_sha256": verified_manifest["assets"][
                            str(control.PROFILE_INSTANCE_POLICY)]["sha256"],
                    }, sort_keys=True))
                    raise SystemExit(0)
                profile_lock_fd = control._take_profile_operation_lock(name)
                try:
                    core = control._core()
                    mapping, instance = core.load_mapping(
                        name, expected_owner_uid=owner_uid, require_ready=False)
                    if mapping.get("state") != "ready":
                        raise control.Refused("recovery proof requires a ready profile")
                    deadline = time.monotonic() + 90.0
                    if mode == "stop":
                        result = control._stop_profile_systemd_units(
                            instance, timeout=90.0, deadline=deadline, mapping=mapping,
                            expected_profile_identity=identity)
                        if result.returncode:
                            raise SystemExit(result.returncode)
                    else:
                        control._require_profile_cleanup_identity(
                            mapping, instance, identity, deadline=deadline)
                        control._require_profile_cleanup_effective_units(
                            instance, mapping, identity, deadline=deadline)
                    control._require_profile_shutdown_terminal(
                        instance, deadline=deadline)
                finally:
                    os.close(profile_lock_fd)
            finally:
                if source_bundle is not None:
                    source_bundle.cleanup()
                os.close(maintenance_fd)
        """)
        if sum((terminal_only, manifest_only)) > 1:
            raise RuntimeError("recovery proof modes are mutually exclusive")
        mode = "manifest" if manifest_only else "terminal" if terminal_only else "stop"
        argv = [
            "/usr/bin/sudo", "-n", "/usr/bin/python3", "-B", "-I", "-c", script,
            str(CONTROL_HELPER), trusted_helper_digest, mode, instance.name,
            str(instance.owner_uid), profile_cleanup_identity_json(identity),
            str(REPO / "lib/vm/profile-control.py"),
            str(REPO / "lib/vm/profile-control-core.py"),
            str(REPO / "lib/vm/vm-instance.py"),
            trusted_core_digest or "", trusted_instance_digest or "",
            str(CONTROL.PROFILE_CONTROL_CORE),
            str(CONTROL.PROFILE_INSTANCE_POLICY),
        ]
        if manifest_only:
            result = subprocess.run(
                argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True, timeout=120, check=False)
        else:
            result = run(argv, timeout=120, check=False)
        require(result.returncode == 0,
                "receipt-bound recovery proof refused or failed under the profile lock")
        if manifest_only:
            try:
                manifest_identity = json.loads(result.stdout)
            except (TypeError, UnicodeError, json.JSONDecodeError) as error:
                raise RuntimeError(
                    "verified control manifest returned malformed recovery dependencies") from error
            require(type(manifest_identity) is dict
                    and set(manifest_identity) == {
                        "helper_sha256", "core_sha256", "instance_sha256"}
                    and all(re.fullmatch(r"[0-9a-f]{64}", manifest_identity[key])
                            for key in (
                                "helper_sha256", "core_sha256", "instance_sha256")),
                    "verified control manifest returned malformed recovery dependencies")
            return manifest_identity
        return None

    def restore_candidate_control() -> None:
        """Leave the disposable runner on current signed control after any failure."""
        identity = registered_profile_cleanup_identity(
            instance.name, instance.owner_uid, run_sha)
        installed_helper = SINGLETON_CI.protected_file_bytes(
            CONTROL_HELPER, limit=4 * 1024 * 1024)
        # Even if no unit appears active, the receipt-bound production proof
        # must reject mixed graphs, residual cgroups, pending jobs, or listeners
        # before any helper replacement or cleanup can proceed.
        if installed_helper == current_helper:
            stop_with_receipt_under_profile_lock(identity)
        else:
            # Never use mismatched installed code for a mutating stop. The
            # independently hash-checked source can prove the already-stopped
            # graph while the signed update path restores the installed helper.
            stop_with_receipt_under_profile_lock(identity, terminal_only=True)
        states = [SINGLETON_CI.service_state(unit) for unit in unit_names]
        require(all(state.get("ActiveState") in ("inactive", "failed")
                    and state.get("MainPID") == "0" for state in states),
                "recovery fixture could not be stopped by native systemd")
        reporter_info = SINGLETON_CI.protected_path_lstat(PROFILE_STAGE_REPORTER)
        if installed_helper != current_helper or reporter_info is None:
            result = run_public_cli_approved(
                ["control", "update"], env=env, timeout=1800, check=False,
                required_confirmation="update")
            require(result.returncode == 0,
                    "cleanup could not restore the current signed control candidate")
            require(SINGLETON_CI.protected_file_bytes(
                        CONTROL_HELPER, limit=4 * 1024 * 1024) == current_helper,
                    "signed update did not restore the exact current profile helper")
            stop_with_receipt_under_profile_lock(identity, terminal_only=True)
        result = run([str(REPO / "lab"), "vm", "profile", "down", instance.name],
                     timeout=90, check=False,
                     env=profile_cleanup_env(env, instance.name, instance.owner_uid, run_sha),
                     capture_diagnostics=True)
        require(result.returncode == 0,
                "cleanup could not remove stopped profile runtime artifacts")
        PROFILE_STARTED = False

    qualification_error: BaseException | None = None
    try:
        verified_manifest = stop_with_receipt_under_profile_lock(
            {}, manifest_only=True)
        require(verified_manifest is not None,
                "current control manifest did not return verified asset identities")
        trusted_helper_digest = verified_manifest["helper_sha256"]
        require(hashlib.sha256(current_helper).hexdigest() == trusted_helper_digest,
                "current recovery helper does not match the verified signed manifest")
        trusted_core_digest = verified_manifest["core_sha256"]
        trusted_instance_digest = verified_manifest["instance_sha256"]
        source_core = (REPO / "lib/vm/profile-control-core.py").read_bytes()
        source_instance = (REPO / "lib/vm/vm-instance.py").read_bytes()
        require(hashlib.sha256(source_core).hexdigest() == trusted_core_digest
                and hashlib.sha256(source_instance).hexdigest() == trusted_instance_digest,
                "current recovery dependencies differ from the verified signed manifest")
        PROFILE_QUALIFICATION_PHASE = "profile_control_recovery_current_start"
        require(SINGLETON_CI.protected_file_bytes(CONTROL_HELPER, limit=4 * 1024 * 1024)
                == current_helper,
                "historical receipt transition did not leave the current signed helper")
        run([str(REPO / "lab"), "vm", "profile", "up", instance.name],
            timeout=1050, env=env, capture_diagnostics=True)
        PROFILE_STARTED = True
        for unit in unit_names:
            require(SINGLETON_CI.service_state(unit).get("ActiveState") == "active",
                    f"current control did not start the exact recovery fixture: {unit}")
        recovery_disk_marker = new_profile_disk_persistence_marker(
            purpose=PROFILE_CONTROL_RECOVERY_MARKER_PURPOSE)
        create_profile_disk_persistence_marker(
            instance, *recovery_disk_marker,
            phase="profile_control_recovery_disk_persistence_create")
        PROFILE_QUALIFICATION_PHASE = "profile_populated_mcp_ticket_create"
        create_output = profile_guest_exec(
            instance,
            profile_mcp_ticket_probe_command("create", mcp_ticket_store, mcp_marker),
            phase=PROFILE_QUALIFICATION_PHASE, timeout=60)
        created = profile_mcp_result(create_output, action="create")
        ticket_number = created["ticket_number"]
        store_digest_before = created["store_sha256"]

        reporter_info = SINGLETON_CI.protected_path_lstat(PROFILE_STAGE_REPORTER)
        require(reporter_info is not None and stat.S_ISREG(reporter_info["mode"])
                and reporter_info["uid"] == 0 and reporter_info["gid"] == 0
                and stat.S_IMODE(reporter_info["mode"]) == 0o644
                and reporter_info["nlink"] == 1,
                "current control recovery reporter has unexpected protected metadata")
        run(["/usr/bin/sudo", "-n", "/usr/bin/rm", "--", str(PROFILE_STAGE_REPORTER)],
            timeout=30)
        PROFILE_QUALIFICATION_PHASE = "profile_control_recovery_optional_reporter_down"
        corrected_down = run(
            [str(REPO / "lab"), "vm", "profile", "down", instance.name],
            timeout=90, check=False,
            env=profile_cleanup_env(env, instance.name, instance.owner_uid, run_sha),
            capture_diagnostics=True)
        require(corrected_down.returncode == 0,
                "corrected profile helper still depends on the optional reporter to stop")
        require(all(SINGLETON_CI.service_state(unit).get("ActiveState")
                    in ("inactive", "failed") for unit in unit_names),
                "corrected down did not stop all exact profile services without the reporter")
        PROFILE_STARTED = False

        PROFILE_QUALIFICATION_PHASE = "profile_control_recovery_signed_update"
        run_public_cli_approved(
            ["control", "update"], env=env, timeout=1800,
            required_confirmation="update")
        require(SINGLETON_CI.protected_file_bytes(CONTROL_HELPER, limit=4 * 1024 * 1024)
                == current_helper,
                "public signed update changed the exact current control helper")
        reporter_info = SINGLETON_CI.protected_path_lstat(PROFILE_STAGE_REPORTER)
        require(reporter_info is not None and stat.S_ISREG(reporter_info["mode"])
                and reporter_info["uid"] == 0 and reporter_info["gid"] == 0
                and stat.S_IMODE(reporter_info["mode"]) == 0o644
                and reporter_info["nlink"] == 1,
                "signed update could not repair reporter absence after corrected shutdown")

        run([str(REPO / "lab"), "vm", "profile", "up", instance.name],
            timeout=1050, env=env, capture_diagnostics=True)
        PROFILE_STARTED = True
        if recovery_disk_marker is None:
            raise RuntimeError("control recovery disk-persistence marker was not created")
        recovery_marker, recovery_value = recovery_disk_marker
        profile_guest_exec(
            instance, SYSTEM_ACCEPTANCE._guest_persistence_marker_command(
                "verify", recovery_marker, recovery_value),
            phase="profile_control_recovery_disk_persistence")
        PROFILE_QUALIFICATION_PHASE = "profile_populated_mcp_control_recovery_readback"
        require(ticket_number is not None and store_digest_before is not None,
                "MCP source-runtime ticket was not recorded before control recovery")
        control_readback = profile_mcp_result(
            profile_guest_exec(
                instance,
                profile_mcp_ticket_probe_command(
                    "verify", mcp_ticket_store, mcp_marker, ticket_number=ticket_number),
                phase=PROFILE_QUALIFICATION_PHASE, timeout=60),
            action="verify")
        require(control_readback["ticket_number"] == ticket_number
                and control_readback["store_sha256"] == store_digest_before,
                "ticket bytes or ticket-engine integrity changed across control recovery")
        profile_guest_exec(
            instance, SYSTEM_ACCEPTANCE._guest_persistence_marker_command(
                "remove", recovery_marker, recovery_value),
            phase="profile_control_recovery_disk_persistence_remove")
        recovery_disk_marker = None
        if workspace_marker is not None and workspace_token is not None:
            verify_profile_workspace_readback(instance, workspace_marker, workspace_token)
        run([str(REPO / "lab"), "vm", "profile", "down", instance.name],
            timeout=90,
            env=profile_cleanup_env(env, instance.name, instance.owner_uid, run_sha),
            capture_diagnostics=True)
        PROFILE_STARTED = False

        mapping_after = json.loads(
            SINGLETON_CI.protected_file_bytes(mapping_path, limit=1024 * 1024))
        disk_after = SINGLETON_CI.protected_path_lstat(instance.disk)
        require(mapping_after["runtime"] == mapping_before["runtime"]
                and mapping_after["workspace"] == mapping_before["workspace"]
                and mapping_after["provisioning"] == mapping_before["provisioning"]
                and disk_after is not None
                and (disk_after["device"], disk_after["inode"])
                == (disk_before["device"], disk_before["inode"]),
                "control recovery changed the runtime pin, workspace assignment, or profile disk")
    except BaseException as error:  # noqa: BLE001 - preserve failure through cleanup
        qualification_error = error
        raise
    finally:
        if recovery_disk_marker is not None:
            primary_phase = PROFILE_QUALIFICATION_PHASE
            marker, _value = recovery_disk_marker
            detail = SINGLETON_CI.sanitize_diagnostic_output(marker)[:120]
            print("profile_control_recovery_marker_cleanup=SKIPPED "
                  f"primary_phase={primary_phase} marker={detail} "
                  "reason=no_unreceipted_profile_restart",
                  file=sys.stderr, flush=True)
        try:
            restore_candidate_control()
        except BaseException as error:  # noqa: BLE001 - report cleanup without hiding qualification failure
            detail = SINGLETON_CI.sanitize_diagnostic_output(str(error))[:500]
            print(f"profile_control_recovery_cleanup=FAIL error={type(error).__name__}: {detail}",
                  file=sys.stderr, flush=True)
            if qualification_error is None:
                raise RuntimeError(
                    "profile-control recovery cleanup failed after successful qualification") \
                    from error
    require(ticket_number is not None and store_digest_before is not None,
            "control recovery did not return its populated MCP ticket evidence")
    print("profile_control_recovery=PASS historical_receipt_transition=true "
          "optional_reporter_down=true signed_update=true "
          "runtime_workspace_disk_preserved=true "
          "disk_marker_verified=true "
          f"workspace_marker_verified={str(workspace_marker is not None).lower()} "
          "mcp_ticket_preserved=true",
          flush=True)
    return ticket_number, store_digest_before


def qualify_named_profile_development(instance, workspace: pathlib.Path) -> None:
    """Run the guest-provisioned Node/npm toolchain against its assigned workspace."""
    workspace_identity = profile_workspace_directory_identity(workspace, instance.owner_uid)
    require(workspace_identity[2] == instance.owner_uid
            and workspace_identity[4] == 0o700,
            "named-profile development workspace has unsafe host identity")
    fixture, files, identities = create_profile_development_fixture(
        workspace, instance.owner_uid)
    guest_root = "/workspace/" + fixture.name
    try:
        command = (
            f"cd {shlex.quote(guest_root)} && node --version && npm --version && "
            "npm --offline --package-lock=false test")
        output = profile_guest_exec(
            instance, command, phase="profile_assigned_workspace_development", timeout=90)
        text = output.decode("utf-8", "replace")
        node_versions = re.findall(r"(?m)^v([0-9]+)\.[0-9]+\.[0-9]+$", text)
        npm_versions = re.findall(r"(?m)^([0-9]+)\.[0-9]+\.[0-9]+$", text)
        require(any(int(version.split(".", 1)[0]) >= 20 for version in node_versions)
                and bool(npm_versions),
                "assigned-profile guest did not expose the supported Node/npm toolchain")
        require(re.search(r"(?m)^# tests 1$", text) is not None
                and re.search(r"(?m)^# pass 1$", text) is not None
                and re.search(r"(?m)^# fail 0$", text) is not None,
                "guest npm test did not pass the assigned-workspace source check")
        print("profile_named_workspace_development=PASS guest_tools=node,npm "
              "guest_test=npm_test assigned_workspace=true host_role=fixture_setup "
              "guest_dependency_install=false host_development_scope=unchanged "
              "npm_network=offline", flush=True)
    finally:
        cleanup_profile_development_fixture(
            workspace, fixture, instance.owner_uid, files, identities)


def profile_mcp_result(output: bytes, *, action: str) -> dict:
    """Decode only the fixed bounded result line emitted by the MCP qualification probe."""
    try:
        lines = output.decode("utf-8", "strict").splitlines()
        records = [line.removeprefix("PROFILE_MCP_RESULT=")
                   for line in lines if line.startswith("PROFILE_MCP_RESULT=")]
        require(len(records) == 1, "guest MCP qualification omitted its result record")
        result = json.loads(records[0])
    except (UnicodeError, json.JSONDecodeError) as error:
        raise RuntimeError("guest MCP qualification result was malformed") from error
    require(isinstance(result, dict) and result.get("action") == action
            and type(result.get("ticket_number")) is int
            and result["ticket_number"] >= 1
            and result.get("validated") is True
            and isinstance(result.get("store_sha256"), str)
            and re.fullmatch(r"[0-9a-f]{64}", result["store_sha256"]) is not None,
            "guest MCP qualification result did not pass ticket-store integrity checks")
    return result


def profile_units_stopped(instance, reason: str) -> None:
    states = [SINGLETON_CI.service_state(unit) for unit in (
        instance.vm_unit, instance.proxy_unit,
        instance.workspace_unit, instance.metrics_unit)]
    require(all(state.get("ActiveState") in ("inactive", "failed")
                and state.get("MainPID") == "0" for state in states), reason)


def qualify_populated_mcp_store_update(
        instance, workspace: pathlib.Path, source_sha: str, ticket_store: str,
        env: dict[str, str], *,
        recovery_workspace_marker: pathlib.Path | None,
        recovery_workspace_token: str | None):
    """Verify populated MCP state across control recovery and a stopped runtime update."""
    global PROFILE_STARTED, PROFILE_QUALIFICATION_PHASE
    global PROFILE_LAST_COMMAND, PROFILE_LAST_COMMAND_STAGE
    global PROFILE_LAST_COMMAND_RESULT, PROFILE_LAST_COMMAND_SEQUENCE
    target_sha = PROFILE_MCP_UPDATE_REFERENCE_SHA
    require(SHA_RE.fullmatch(source_sha) is not None and source_sha != target_sha,
            "populated-store update requires two distinct full runtime SHAs")
    source_bundle = profile_mcp_bundle_fingerprint(source_sha)
    target_bundle = profile_mcp_bundle_fingerprint(target_sha)
    require(source_bundle == target_bundle,
            "fixed MCP persistence update reference no longer has identical MCP runtime inputs")
    profile_units_stopped(instance, "MCP update qualification must begin with a stopped profile")
    mapping_path = pathlib.Path("/etc/little-mester-vm/profiles") / instance.name / "profile.json"
    mapping_bytes_before_settings = SINGLETON_CI.protected_file_bytes(
        mapping_path, limit=1024 * 1024)
    mapping_before_settings = json.loads(mapping_bytes_before_settings)
    require(mapping_before_settings.get("runtime", {}).get("sha") == source_sha
            and mapping_before_settings.get("state") == "ready"
            and mapping_before_settings.get("transaction") is None
            and mapping_before_settings.get("workspace", {}).get("path") == str(workspace),
            "MCP update fixture is not pinned to the candidate with the assigned workspace")

    marker = secrets.token_hex(16)
    workspace_marker = create_workspace_marker(
        workspace, name=instance.name, owner_uid=instance.owner_uid)
    target_instance = CONTROL._instance(instance.name, instance.owner_uid, target_sha)
    try:
        PROFILE_QUALIFICATION_PHASE = "profile_populated_mcp_settings_enable"
        run([str(REPO / "lab"), "vm", "profile", "mcp", "enable", instance.name,
             "--ticket-store", ticket_store],
            timeout=180, env=env, capture_diagnostics=True)
        require(SINGLETON_CI.protected_file_bytes(
            mapping_path, limit=1024 * 1024) == mapping_bytes_before_settings,
            "MCP enablement changed profile identity or workspace metadata")

        ticket_number, store_digest_before = qualify_profile_control_recovery(
            instance, env, recovery_workspace_marker, recovery_workspace_token,
            run_sha=source_sha, mcp_ticket_store=ticket_store, mcp_marker=marker)
        profile_units_stopped(instance, "populated MCP fixture did not stop before runtime update")

        mapping_before_update = json.loads(
            SINGLETON_CI.protected_file_bytes(mapping_path, limit=1024 * 1024))
        disk_before_update = profile_vm_disk_identity(instance)
        require(mapping_before_update == mapping_before_settings,
                "MCP setting or ticket creation unexpectedly changed protected profile metadata")
        workspace_identity_before = profile_workspace_directory_identity(
            workspace, instance.owner_uid)
        PROFILE_QUALIFICATION_PHASE = "profile_populated_mcp_runtime_update"
        timed_run(
            Stage.PROFILE_FUNCTIONAL_ACCEPTANCE,
            [str(REPO / "lab"), "vm", "--profile", instance.name,
              "--sha", target_sha, "update"],
            timeout=1800, env=env, capture_diagnostics=True,
            diagnostic_stage="profile_populated_mcp_runtime_update")

        mapping_after_update = json.loads(
            SINGLETON_CI.protected_file_bytes(mapping_path, limit=1024 * 1024))
        disk_after_update = profile_vm_disk_identity(instance)
        workspace_identity_after = profile_workspace_directory_identity(
            workspace, instance.owner_uid)
        before_without_runtime = {
            key: value for key, value in mapping_before_update.items() if key != "runtime"}
        after_without_runtime = {
            key: value for key, value in mapping_after_update.items() if key != "runtime"}
        require(mapping_after_update.get("state") == "ready"
                and mapping_after_update.get("transaction") is None
                and mapping_after_update.get("runtime", {}).get("sha") == target_sha
                and before_without_runtime == after_without_runtime
                and disk_before_update == disk_after_update
                and workspace_identity_before == workspace_identity_after,
                "stopped runtime update changed protected workspace/profile identity or disk")
        record_profile_cleanup_identity(
            instance.name, instance.owner_uid, source_sha, runtime_sha=target_sha)

        PROFILE_QUALIFICATION_PHASE = "profile_populated_mcp_runtime_update_readback"
        PROFILE_STARTED = True
        run([str(REPO / "lab"), "vm", "profile", "up", instance.name],
            timeout=1050, env=env, progress=_profile_startup_progress(target_instance))
        verify_output = profile_guest_exec(
            target_instance,
            profile_mcp_ticket_probe_command(
                "verify", ticket_store, marker, ticket_number=ticket_number),
            phase="profile_populated_mcp_runtime_update_readback", timeout=60)
        verified = profile_mcp_result(verify_output, action="verify")
        require(verified["ticket_number"] == ticket_number
                and verified["store_sha256"] == store_digest_before,
                "MCP ticket bytes or ticket-engine integrity changed across runtime update")

        workspace_name, workspace_value = workspace_marker
        workspace_script = (
            "from pathlib import Path\n"
            f"p=Path('/workspace/{workspace_name}')\n"
            f"assert p.read_text(encoding='ascii') == {workspace_value!r}\n"
            "print('assigned-workspace-identity=verified')\n"
        )
        workspace_output = profile_guest_exec(
            target_instance, "python3 -I -c " + shlex.quote(workspace_script),
            phase="profile_populated_mcp_workspace_identity", timeout=30)
        require(workspace_output.strip() == b"assigned-workspace-identity=verified",
                "guest workspace identity did not survive the stopped-profile update")
        run([str(REPO / "lab"), "vm", "profile", "down", instance.name],
            timeout=90,
            env=profile_cleanup_env(env, instance.name, instance.owner_uid, source_sha),
            progress=_profile_shutdown_progress(target_instance))
        profile_units_stopped(
            target_instance, "updated MCP profile did not stop cleanly after readback")
        PROFILE_STARTED = False
        print("profile_populated_mcp_update=PASS distinct_runtime_sha=true "
              "same_mcp_bundle=true ticket_store_validated=true ticket_bytes_preserved=true "
              "protected_settings_preserved=true workspace_identity_preserved=true "
              "update_executor=host_public_profile_cli "
              "ticket_probe=guest_protected_launcher store_validation=guest_mcp_validate "
              "different_mcp_bundle_compatibility=NOT_TESTED "
              f"source_sha={source_sha} target_sha={target_sha} "
              f"mcp_bundle_fingerprint={source_bundle}", flush=True)
        return target_instance
    finally:
        active_error = sys.exc_info()[1]
        primary_evidence = (
            PROFILE_QUALIFICATION_PHASE, PROFILE_LAST_COMMAND,
            PROFILE_LAST_COMMAND_STAGE, PROFILE_LAST_COMMAND_RESULT,
            PROFILE_LAST_COMMAND_SEQUENCE)
        try:
            if PROFILE_STARTED:
                PROFILE_QUALIFICATION_PHASE = "profile_populated_mcp_update_cleanup"
                try:
                    run([str(REPO / "lab"), "vm", "profile", "down", instance.name],
                        timeout=90, check=False,
                        env=profile_cleanup_env(env, instance.name, instance.owner_uid, source_sha),
                        progress=_profile_shutdown_progress(instance))
                    profile_units_stopped(
                        instance, "MCP update cleanup could not stop the disposable profile")
                except BaseException as error:  # noqa: BLE001 - preserve started-state for outer cleanup
                    detail = SINGLETON_CI.sanitize_diagnostic_output(str(error))[:300]
                    print("profile_populated_mcp_cleanup=FAIL "
                          f"error={type(error).__name__}: {detail}", file=sys.stderr, flush=True)
                else:
                    PROFILE_STARTED = False
            remove_workspace_marker(workspace, workspace_marker, instance.owner_uid)
        finally:
            if active_error is not None:
                (PROFILE_QUALIFICATION_PHASE, PROFILE_LAST_COMMAND,
                 PROFILE_LAST_COMMAND_STAGE, PROFILE_LAST_COMMAND_RESULT,
                 PROFILE_LAST_COMMAND_SEQUENCE) = primary_evidence


def finish_profile_functional_acceptance(profile_functional_started: float) -> None:
    """Report functional completion after shutdown; retain earlier stage failures."""
    failure = _mandatory_functional_failure()
    if failure is None:
        for gate in ("named_profile_development", "populated_mcp_update"):
            record = PROFILE_SUMMARY_STAGES.get(gate)
            if record is None or record.get("status") != "PASS":
                status = "NOT RUN" if record is None else str(record.get("status", "invalid"))
                failure = (
                    "FAIL", f"mandatory named-profile prerequisite {gate} was {status}",
                    record.get("duration_ms") if record is not None
                    and type(record.get("duration_ms")) is int else None)
                break
    if failure is not None:
        record_profile_stage(
            "profile_functional", "FAIL", reason=failure[1],
            duration_ms=max(0, round((time.monotonic() - profile_functional_started) * 1000)))
        finalize_proc_security("named-profile")
        raise RuntimeError("one or more mandatory named-profile functional stages failed: "
                           + failure[1])
    record_profile_stage(
        "profile_functional", "PASS",
        reason=("install, guest-local first boot, assigned-workspace development, native MCP "
                "update, persistence, isolation, and shutdown passed"),
        duration_ms=max(0, round((time.monotonic() - profile_functional_started) * 1000)))
    finalize_proc_security("named-profile")
    print("named_profile_functional_acceptance=PASS security_observer="
          f"{'FAIL' if PROFILE_PROC_SECURITY_FAILED else 'PASS'}", flush=True)
    if PROFILE_PROC_SECURITY_FAILED:
        print("named_profile_kvm_qualification=FAIL "
              "functional_acceptance=PASS security_acceptance=FAIL",
              file=sys.stderr, flush=True)
        raise RuntimeError("required workspace proc security observer did not pass")
    print("named_profile_kvm_qualification=PASS path=signed-install/guest-local-first-boot/"
          "workspace/network/metrics/"
          "ssh/tui/native-mcp-update/development/forced-stop-restart/down kvm=real")


def qualification_enrolled(*, service_only: bool = False) -> None:
    global PROFILE_QUALIFICATION_PHASE, PROFILE_STARTED
    global PROFILE_VERIFIED_SHUTDOWN_DURATION_MS
    sha = os.environ["GITHUB_SHA"]
    owner_uid = os.getuid()
    owner = pwd.getpwuid(owner_uid)
    candidate = CI_INSTALL_PARENT / sha
    instance = CONTROL._instance(PROFILE_NAME, owner_uid, sha)
    peer_instance = CONTROL._instance(PROFILE_PEER_NAME, owner_uid, sha)
    control_gid = __import__("grp").getgrnam("lm-vm-control").gr_gid
    require(control_gid in os.getgroups(), "owner process must refresh enrolled supplementary groups")
    capture_profile_journal_cursor()

    PROFILE_QUALIFICATION_PHASE = Stage.PROFILE_CONTROL_INSTALL.value
    with profile_acceptance_stage("profile_control_install", report_timing=False):
        SINGLETON_CI.verify_profile_control_assets(sha)
        assert_absent(pathlib.Path("/usr/lib/little-mester-vm/parent-provision.py"))
        print("profile_control_singleton_provisioner=ABSENT selected_runtime_only=true", flush=True)
        root_manifest = CONTROL.PROFILE_VIRTIOFS_ROOT / "manifest.json"
        root_info = SINGLETON_CI.protected_path_lstat(CONTROL.PROFILE_VIRTIOFS_ROOT)
        require(root_info is not None and stat.S_ISDIR(root_info["mode"])
                and root_info["uid"] == 0 and root_info["gid"] == 0
                and stat.S_IMODE(root_info["mode"]) == 0o555
                and SINGLETON_CI.protected_path_lstat(root_manifest) is not None,
                "signed common install did not publish the protected minimal virtiofs root")
        CONTROL._verify_profile_virtiofs_root()
        print("profile_workspace_root=PASS signed_recipe=true root_read_only=true", flush=True)
        verify_profile_runtime_checkpoint("after-control-install", sha)

    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": owner.pw_dir,
           "LANG": "C", "LC_ALL": "C", "TERM": "xterm-256color"}
    workspace = pathlib.Path(tempfile.mkdtemp(prefix="lm-profile-workspace-", dir="/tmp"))
    original_workspace = workspace
    os.chmod(workspace, 0o700)
    workspace_info = os.lstat(workspace)
    require(workspace_info.st_uid == owner_uid and stat.S_IMODE(workspace_info.st_mode) == 0o700,
            "hosted workspace fixture has unsafe ownership or mode")
    PROFILE_QUALIFICATION_PHASE = Stage.PROFILE_INSTALL.value
    with profile_acceptance_stage("profile_install", report_timing=False):
        install_result = timed_run(
            Stage.PROFILE_INSTALL,
            [str(REPO / "lab"), "vm", "profile", "install", PROFILE_NAME],
            timeout=600, env=env, capture_diagnostics=True)
        record_profile_cleanup_identity(
            PROFILE_NAME, owner_uid, sha,
            fresh_install_output=install_result.stdout or "")
    mapping_path = pathlib.Path("/etc/little-mester-vm/profiles") / PROFILE_NAME / "profile.json"
    mapping = json.loads(SINGLETON_CI.protected_file_bytes(mapping_path, limit=1024 * 1024))
    require(mapping.get("state") == "ready" and mapping.get("transaction") is None
            and mapping.get("runtime", {}).get("sha") == sha
            and mapping.get("base", {}).get("source_sha256")
            == CONTROL._core().APPROVED_BASE_IMAGE_SHA256
            and mapping.get("base", {}).get("manifest_sha256")
            == CONTROL.PROFILE_BASE_MANIFEST
            and mapping.get("provisioning", {}).get("artifacts", {}).get("disk", {}).get("virtual_size")
            == 64 * 1024**3,
            "named profile did not publish a ready mapping pinned to the exact candidate")
    disk_record = mapping["provisioning"]["artifacts"]["disk"]
    require("device" not in disk_record and "inode" not in disk_record,
            "new profile disk evidence must not persist host filesystem identity numbers")
    base_path = instance.base_path
    base_info = SINGLETON_CI.protected_path_lstat(base_path)
    require(base_info is not None and stat.S_ISREG(base_info["mode"])
            and base_info["uid"] == 0 and base_info["gid"] == 0
            and stat.S_IMODE(base_info["mode"]) == 0o444
            and base_info["nlink"] == 1,
            "production profile install did not retain the protected approved base")
    overlay_info = SINGLETON_CI.protected_path_lstat(instance.disk)
    require(overlay_info is not None and stat.S_ISREG(overlay_info["mode"])
            and overlay_info["uid"] == mapping["accounts"]["vm"]["uid"]
            and overlay_info["gid"] == mapping["accounts"]["vm"]["gid"]
            and stat.S_IMODE(overlay_info["mode"]) == 0o600
            and overlay_info["nlink"] == 1
            and overlay_info["size"] >= 65536
            and 0 < disk_record["allocated_bytes"] < 64 * 1024**3,
            "ready profile mapping does not describe its protected sparse overlay")
    qemu_info_result = run(
        ["/usr/bin/sudo", "-n", "/usr/bin/qemu-img", "info", "--output=json",
         "-f", "qcow2", str(instance.disk)], timeout=30, capture_diagnostics=True)
    try:
        qemu_info = json.loads(qemu_info_result.stdout)
    except (TypeError, json.JSONDecodeError) as error:
        raise RuntimeError("qemu-img returned malformed installed-overlay metadata") from error
    require(qemu_info.get("format") == "qcow2"
            and qemu_info.get("virtual-size") == 64 * 1024**3
            and qemu_info.get("backing-filename") == str(base_path)
            and qemu_info.get("full-backing-filename") == str(base_path)
            and qemu_info.get("backing-filename-format") == "qcow2"
            and qemu_info.get("data-file") in (None, "")
            and qemu_info.get("data-file-raw") in (None, False)
            and qemu_info.get("actual-size") == disk_record["allocated_bytes"],
            "public profile install did not create the expected overlay-to-base qcow2")
    assert_absent(pathlib.Path("/usr/lib/little-mester-vm/parent-provision.py"))
    print("profile_install=PASS production_cli=true mapping=v2 state=ready "
          "approved_base=true sparse_overlay=64GiB", flush=True)
    verify_profile_runtime_checkpoint("after-profile-provisioning", sha)
    _mapping, instance = load_qualification_instance(PROFILE_NAME, owner_uid, sha)
    verify_restricted_interactive_authorization(instance, owner_uid)

    # Independently start the installed workspace unit first. The protected
    # installer has created the real unit; only its fixed assignment helper
    # is used here so the virtiofsd service can be qualified with QEMU off.
    PROFILE_STARTED = True
    PROFILE_QUALIFICATION_PHASE = "profile_workspace_unit_only_prepare"
    prepare_profile_workspace_for_unit_only(instance, workspace, REPO)
    _mapping, instance = load_qualification_instance(PROFILE_NAME, owner_uid, sha)
    verify_profile_runtime_checkpoint("before-workspace-unit-start", sha)
    qemu_before = SINGLETON_CI.service_state(instance.vm_unit)
    require(qemu_before.get("ActiveState") in ("inactive", "failed")
            and qemu_before.get("MainPID") == "0",
            "named profile QEMU was active before workspace-only qualification")
    PROFILE_QUALIFICATION_PHASE = Stage.PROFILE_WORKSPACE_UNIT_ONLY_START.value
    def production_workspace_attempt() -> None:
        nonlocal standalone_evidence
        begin_profile_qualification_attempt(
            instance.workspace_unit, Stage.PROFILE_WORKSPACE_UNIT_ONLY_START.value)
        timed_run(Stage.PROFILE_WORKSPACE_UNIT_ONLY_START,
                  ["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "start",
                   instance.workspace_unit], timeout=60, capture_diagnostics=True)
        standalone_evidence = verify_profile_workspace_service(
            instance, owner_uid, workspace,
            allow_proc_inconclusive=not service_only)
        print("profile_workspace_unit_only_process=" + json.dumps(
            standalone_evidence["process"], sort_keys=True,
            separators=(",", ":")), flush=True)
        print("profile_workspace_unit_only_socket=" + json.dumps(
            standalone_evidence["socket_metadata"], sort_keys=True,
            separators=(",", ":")), flush=True)

    standalone_evidence = None
    with profile_acceptance_stage("workspace_unit", report_timing=False):
        production_workspace_attempt()
    if service_only:
        with profile_acceptance_stage("workspace_services"):
            retained_workspaces = qualify_workspace_services_only(instance, workspace, sha, env)
        PROFILE_STARTED = False
        qualify_public_profile_control_teardown(
            sha=sha, profile_names=(PROFILE_NAME, PROFILE_PEER_NAME),
            workspace_paths=retained_workspaces)
        record_profile_stage(
            "cleanup", "PASS", reason="workspace services and profile-control fixtures removed safely",
            duration_ms=PROFILE_VERIFIED_SHUTDOWN_DURATION_MS)
        return
    qemu_still_stopped = SINGLETON_CI.service_state(instance.vm_unit)
    require(qemu_still_stopped.get("ActiveState") in ("inactive", "failed")
            and qemu_still_stopped.get("MainPID") == "0",
            "workspace-only qualification unexpectedly started named profile QEMU")
    timed_run(Stage.PROFILE_WORKSPACE_UNIT_ONLY_DOWN,
              [str(REPO / "lab"), "vm", "profile", "down", PROFILE_NAME],
              timeout=90, env=profile_cleanup_env(
                  env, PROFILE_NAME, owner_uid, sha), capture_diagnostics=True)
    require(SINGLETON_CI.service_state(instance.workspace_unit).get("ActiveState")
            in ("inactive", "failed")
            and SINGLETON_CI.protected_path_lstat(instance.workspace_socket) is None
            and SINGLETON_CI.protected_path_lstat(
                pathlib.Path(str(instance.workspace_socket) + ".pid")) is None,
            "workspace-only qualification did not stop and clean its socket")
    print("profile_workspace_unit_only=PASS installed_unit=true qemu_started=false "
          "namespace=true nr_open=true descriptor_limit=true", flush=True)

    qualify_guest_local_profile_first_boot(owner_uid, sha, env)

    # Now exercise the normal owner command, which starts workspace first,
    # verifies the live daemon, and only then starts QEMU.
    profile_functional_started = time.monotonic()
    PROFILE_QUALIFICATION_PHASE = Stage.PROFILE_VM_START_READINESS.value
    startup_timer = STAGE_REPORTING.StageTimer()
    with profile_acceptance_stage("profile_vm_start", report_timing=False):
        with startup_timer.timed_stage(Stage.PROFILE_VM_START_READINESS):
            run([str(REPO / "lab"), "vm", "profile", "up", PROFILE_NAME,
                 "--dir", str(workspace)],
                 timeout=1050, env=env, reporter=startup_timer,
                 stage=Stage.PROFILE_VM_START_READINESS, progress_interval=15,
                 capture_diagnostics=True,
                 progress=_profile_startup_progress(instance))
        public_verify_timer = STAGE_REPORTING.StageTimer()
        with profile_acceptance_stage("public_profile_verify"):
            run([str(REPO / "lab"), "vm", "--profile", PROFILE_NAME, "verify"],
                timeout=60, env=env, reporter=public_verify_timer,
                stage=Stage.PROFILE_VM_START_READINESS, progress_interval=15,
                capture_diagnostics=True)
        mapping = json.loads(
            SINGLETON_CI.protected_file_bytes(mapping_path, limit=1024 * 1024))
        require(mapping.get("workspace", {}).get("path") == str(workspace),
                "profile did not commit its exact requested workspace assignment")
        _mapping, instance = load_qualification_instance(PROFILE_NAME, owner_uid, sha)
        timed_run(Stage.PROFILE_STATUS,
                  [str(REPO / "lab"), "vm", "profile", "status", PROFILE_NAME],
                  timeout=30, env=env)
    mcp_ticket_store = PROFILE_MCP_STORE_PREFIX + uuid.uuid4().hex
    with profile_acceptance_stage(
            "native_mcp_store_prepare",
            reason="private assigned-store directory prepared for native MCP persistence probe"):
        profile_guest_exec(
            instance, profile_mcp_store_prepare_command(mcp_ticket_store),
            phase="profile_native_mcp_store_prepare", timeout=30)

    # Keep interactive SSH mandatory but independent from production VM
    # readiness timing and from the later safe lifecycle/concurrency checks.
    try:
        with profile_acceptance_stage(
                "noninteractive_guest_exec",
                reason="public bounded guest command preserved exact stdout"):
            qualify_profile_noninteractive_guest_exec(instance)
    except Exception as error:  # noqa: BLE001 - preserve the failed independent exec stage
        print(f"profile_guest_exec=FAIL error={type(error).__name__}",
              file=sys.stderr, flush=True)
    else:
        print("profile_guest_exec=PASS public_route=true exact_stdout=true", flush=True)

    try:
        with profile_acceptance_stage(
                "guest_timeout",
                reason="managed GNU identity and remote same-process-group cleanup passed"):
            qualify_profile_guest_timeout(instance)
    except Exception as error:  # noqa: BLE001 - keep timeout qualification distinct
        print(f"profile_guest_timeout=FAIL error={type(error).__name__}",
              file=sys.stderr, flush=True)

    with profile_acceptance_stage(
            "named_profile_development",
            reason="guest Node/npm ran a dependency-free test from the assigned workspace",
            report_timing=False):
        qualify_named_profile_development(instance, workspace)

    interactive_started = time.monotonic()
    PROFILE_QUALIFICATION_PHASE = "profile_interactive_ssh"
    ssh_timer = STAGE_REPORTING.StageTimer()
    try:
        with ssh_timer.timed_stage(Stage.PROFILE_INTERACTIVE_SSH):
            interactive_evidence = qualify_profile_interactive_ssh(
                instance, env, reporter=ssh_timer)
    except Exception as error:  # noqa: BLE001 - continue lifecycle after interactive SSH failure
        PROFILE_QUALIFICATION_PHASE = "profile_interactive_ssh"
        record_profile_stage(
            "interactive_ssh", "FAIL",
            reason=f"{type(error).__name__}: {error}",
            duration_ms=max(0, round((time.monotonic() - interactive_started) * 1000)))
        print("profile_ssh=FAIL session_established=not-qualified "
              "input_delivered=not-qualified command_executed=not-qualified "
              "completion=not-qualified", file=sys.stderr, flush=True)
    else:
        PROFILE_QUALIFICATION_PHASE = "profile_interactive_ssh"
        record_profile_stage(
            "interactive_ssh", "PASS",
            reason="public interactive route executed its command and exited cleanly",
            duration_ms=max(0, round((time.monotonic() - interactive_started) * 1000)))
        print("profile_ssh=PASS "
              f"session_established={'command_executed' if interactive_evidence['session_established'] else 'failed'} "
              f"input_delivered={'local_pty_write_complete' if interactive_evidence['input_delivered'] else 'failed'} "
              f"command_executed={'guest_marker_observed' if interactive_evidence['command_executed'] else 'failed'} "
              f"completion={'pty_eof_and_ssh_exit_0' if interactive_evidence['completed'] else 'failed'} "
              "startup_file_mutation=false", flush=True)

    workspace_service_evidence = verify_profile_workspace_service(
        instance, owner_uid, workspace, allow_proc_inconclusive=True)
    print("profile_workspace_process=" + json.dumps(
        workspace_service_evidence["process"], sort_keys=True,
        separators=(",", ":")), flush=True)
    print("profile_workspace_socket=" + json.dumps(
        workspace_service_evidence["socket_metadata"], sort_keys=True,
        separators=(",", ":")), flush=True)
    proc_view = workspace_service_evidence["proc_exposure"]
    if proc_view["status"] == "accepted":
        read_only = ("unobserved" if proc_view["descriptor_views"][0]["read_only"] is None
                     else "true" if proc_view["descriptor_views"][0]["read_only"]
                     else "false")
        print("profile_workspace_proc_exposure=PASS native_fd_directory=true "
              "descriptor_identity=true bounded_numeric_fd_entries=true detached_mount=true "
              f"mount_read_only={read_only} namespace_bound=true", flush=True)
    print("profile_workspace_service=PASS effective_unit=true process_identity=true "
          "unit_minimal_root=true daemon_workspace_root=true namespace=true",
          flush=True)
    verify_profile_network(instance)
    metrics_before = profile_metrics_identity(instance)
    profile_guest_exec(
        instance, SYSTEM_ACCEPTANCE.host_metrics_contract_command(),
        phase="profile_guest_metrics_contract")
    profile_guest_exec(
        instance, SYSTEM_ACCEPTANCE.direct_egress_blocked_command(),
        phase="profile_guest_direct_egress")
    workspace_token = uuid.uuid4().hex
    workspace_coherence_failure = None
    workspace_secondary_gid_qualified = False
    coherence_started = time.monotonic()
    try:
        workspace_marker = verify_profile_workspace(instance, workspace, workspace_token)
    except ProfileWorkspaceCoherenceError as error:
        workspace_coherence_failure = error
        record_profile_stage(
            "workspace_coherence", "FAIL", reason=str(error),
            duration_ms=max(0, round((time.monotonic() - coherence_started) * 1000)))
    else:
        record_profile_stage(
            "workspace_coherence", "PASS",
            reason="immediate bidirectional data, metadata, and directory visibility passed",
            duration_ms=max(0, round((time.monotonic() - coherence_started) * 1000)))

    # The secondary-GID path is an independent ownership/mapping contract.
    # Run it even if ordinary live coherence failed; its security assertions
    # remain fail-closed rather than being folded into a coherence result.
    if not workspace_secondary_gid_qualified:
        try:
            verify_profile_workspace_secondary_gid(instance, workspace, workspace_token)
        except ProfileWorkspaceCoherenceError as error:
            if workspace_coherence_failure is None:
                workspace_coherence_failure = error
            record_profile_stage(
                "workspace_coherence", "FAIL", reason=str(error),
                duration_ms=max(0, round((time.monotonic() - coherence_started) * 1000)))
        else:
            workspace_secondary_gid_qualified = True

    workspace_persistence_failure = None
    workspace_marker = workspace / ".profile-persistence-fixture"
    persistence_started = time.monotonic()
    try:
        workspace_marker = create_profile_workspace_persistence_marker(
            instance, workspace, workspace_token)
    except ProfileWorkspaceCoherenceError as error:
        workspace_persistence_failure = str(error)
    except OSError as error:
        workspace_persistence_failure = (
            f"host fixture operation failed ({type(error).__name__})")
    print("profile_workspace_network_metrics=PASS guest_write=true direct_egress=blocked",
          flush=True)
    (persistence_marker, persistence_value, disk_persistence_created,
     disk_persistence_failure) = qualify_profile_tui_independently(instance, env)

    # Keep named-profile recovery separate from the default fixed-unit
    # SIGSTOP proof: profile-control has its own QMP/shutdown adapter and
    # service layout, so that fallback result is not transferable here.
    forced_kill = timed_run(
        Stage.PROFILE_FORCED_PROCESS_STOP,
        ["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "kill",
         "--signal=KILL", "--kill-who=main", instance.vm_unit],
        timeout=30, env=env)
    print(f"profile_forced_stop_signal=PASS signal=KILL status={forced_kill.returncode}",
          flush=True)
    forced_deadline = time.monotonic() + 30
    forced_state = None
    while time.monotonic() < forced_deadline:
        forced_state = SINGLETON_CI.service_state(instance.vm_unit)
        if (forced_state.get("ActiveState") in ("inactive", "failed")
                and forced_state.get("MainPID") == "0"):
            break
        time.sleep(0.25)
    else:
        raise RuntimeError("forced profile QEMU stop did not reach a dead systemd state")
    print("profile_forced_stop_death=PASS active_state="
          f"{forced_state.get('ActiveState')} main_pid=0", flush=True)
    down_result = timed_run(
        Stage.PROFILE_FORCED_STOP_RECOVERY_CLEANUP,
        [str(REPO / "lab"), "vm", "profile", "down", PROFILE_NAME],
        timeout=90, env=profile_cleanup_env(
            env, PROFILE_NAME, owner_uid, sha),
        progress=_profile_shutdown_progress(instance))
    print(f"profile_forced_stop_down=PASS status={down_result.returncode}", flush=True)
    stale_artifacts = {
        "qmp_socket": instance.qmp_socket,
        "metrics_socket": instance.metrics_socket,
        "workspace_socket": instance.workspace_socket,
        "workspace_pid": pathlib.Path(str(instance.workspace_socket) + ".pid"),
        "proxy_port": instance.proxy_port_file,
    }
    retained_artifacts = [
        label for label, path in stale_artifacts.items()
        if SINGLETON_CI.protected_path_lstat(path) is not None]
    require(not retained_artifacts,
            "forced-stop cleanup left stale QMP, workspace socket/pid, or proxy evidence")
    print("profile_forced_stop_artifact_cleanup=PASS "
          "qmp_socket=absent metrics_socket=absent workspace_socket=absent "
          "workspace_pid=absent proxy_port=absent", flush=True)
    restart_result = timed_run(
        Stage.PROFILE_FORCED_STOP_RECOVERY_RESTART,
        [str(REPO / "lab"), "vm", "profile", "up", PROFILE_NAME],
        timeout=1050, env=env, progress=_profile_startup_progress(instance))
    print(f"profile_forced_stop_restart=PASS status={restart_result.returncode}", flush=True)
    _mapping, instance = load_qualification_instance(PROFILE_NAME, owner_uid, sha)
    verify_profile_network(instance)
    metrics_after = profile_metrics_identity(instance)
    require(metrics_after[0] != metrics_before[0],
            "profile metrics process identity did not rotate after forced-stop recovery")
    profile_guest_exec(
        instance, SYSTEM_ACCEPTANCE.host_metrics_contract_command(),
        phase="profile_guest_metrics_after_recovery")
    workspace_persistence_post_failure = disk_persistence_failure
    disk_marker_retained = False
    if disk_persistence_created:
        try:
            profile_guest_exec(instance, SYSTEM_ACCEPTANCE._guest_persistence_marker_command(
                "verify", persistence_marker, persistence_value),
                phase="profile_guest_persistence_after_recovery")
            disk_marker_retained = True
        except Exception as error:  # noqa: BLE001 - retain independent workspace readback
            workspace_persistence_post_failure = (
                f"guest disk-persistence verification failed ({type(error).__name__})")
    try:
        verify_profile_workspace_readback(instance, workspace_marker, workspace_token)
    except (ProfileWorkspaceCoherenceError, OSError) as error:
        workspace_persistence_post_failure = (
            str(error) if isinstance(error, ProfileWorkspaceCoherenceError)
            else f"workspace guest readback failed ({type(error).__name__})")

    try:
        marker_evidence = profile_workspace_host_file_evidence(workspace_marker)
        profile_workspace_require_file_security(
            "workspace-marker-after-forced-stop-recovery", marker_evidence, None,
            owner_uid=instance.owner_uid,
            owner_gid=pwd.getpwuid(instance.owner_uid).pw_gid, mode=0o600)
        workspace_marker_retained = (
            not marker_evidence["content_truncated"]
            and base64.b64decode(marker_evidence["content_b64"], validate=True)
            == ("guest-workspace-" + workspace_token).encode("ascii"))
    except ProfileWorkspaceCoherenceError:
        workspace_marker_retained = False
    if not workspace_marker_retained and workspace_persistence_post_failure is None:
        workspace_persistence_post_failure = (
            "host workspace marker was not retained unchanged after forced stop")

    # Secondary-GID identity is a security/authorization gate, independent
    # from the ordinary workspace content-persistence result.
    try:
        verify_profile_workspace_secondary_gid_readback(
            instance, workspace, workspace_token)
    except ProfileWorkspaceCoherenceError as error:
        if workspace_persistence_post_failure is None:
            workspace_persistence_post_failure = str(error)
    if (workspace_persistence_failure is None
            and workspace_persistence_post_failure is None):
        record_profile_stage(
            "workspace_persistence", "PASS",
            reason="guest-originated workspace marker was verified before and after VM restart",
            duration_ms=max(0, round((time.monotonic() - persistence_started) * 1000)))
    else:
        failure = workspace_persistence_failure or workspace_persistence_post_failure
        record_profile_stage(
            "workspace_persistence", "FAIL", reason=str(failure),
            duration_ms=max(0, round((time.monotonic() - persistence_started) * 1000)))
        if workspace_coherence_failure is None:
            workspace_coherence_failure = ProfileWorkspaceCoherenceError(str(failure))
    persistence_status = (
        "PASS" if disk_marker_retained and workspace_marker_retained
        and workspace_persistence_failure is None
        and workspace_persistence_post_failure is None else "FAIL")
    print(f"profile_forced_stop_persistence={persistence_status} "
          f"disk_marker={str(disk_marker_retained).lower()} "
          f"workspace_marker={str(workspace_marker_retained).lower()} "
          "metrics_run_id_rotated=true",
          flush=True)

    # Keep the first real VM up while a second profile with the same
    # immutable runtime starts. Every role probes the other profile's
    # installed private artifacts through the live process root, after
    # dropping to that unit's actual UID, GID, and supplementary groups.
    peer_workspace = pathlib.Path(tempfile.mkdtemp(
        prefix="lm-profile-peer-workspace-", dir="/tmp"))
    os.chmod(peer_workspace, 0o700)
    peer_workspace_info = os.lstat(peer_workspace)
    require(peer_workspace_info.st_uid == owner_uid
            and stat.S_IMODE(peer_workspace_info.st_mode) == 0o700,
            "peer workspace fixture has unsafe ownership or mode")
    PROFILE_QUALIFICATION_PHASE = "profile_cross_isolation_install"
    with profile_acceptance_stage("peer_profile_install", report_timing=False):
        install_result = timed_run(
            Stage.PROFILE_INSTALL,
            [str(REPO / "lab"), "vm", "profile", "install", PROFILE_PEER_NAME],
            timeout=600, env=env, capture_diagnostics=True)
        record_profile_cleanup_identity(
            PROFILE_PEER_NAME, owner_uid, sha,
            fresh_install_output=install_result.stdout or "")
        _peer_mapping, peer_instance = load_qualification_instance(
            PROFILE_PEER_NAME, owner_uid, sha)
        require(_peer_mapping.get("state") == "ready"
                and _peer_mapping.get("transaction") is None,
                "peer profile install did not publish a ready pinned mapping")
    PROFILE_QUALIFICATION_PHASE = "profile_cross_isolation_start"
    peer_startup_timer = STAGE_REPORTING.StageTimer()
    with peer_startup_timer.timed_stage(Stage.PROFILE_VM_START_READINESS):
        run([str(REPO / "lab"), "vm", "profile", "up", PROFILE_PEER_NAME,
             "--dir", str(peer_workspace)], timeout=1050, env=env,
             reporter=peer_startup_timer, stage=Stage.PROFILE_VM_START_READINESS,
             progress_interval=15, capture_diagnostics=True,
             progress=_profile_startup_progress(peer_instance))
    peer_mapping, peer_instance = load_qualification_instance(
        PROFILE_PEER_NAME, owner_uid, sha)
    require(peer_mapping.get("workspace", {}).get("path") == str(peer_workspace),
            "peer profile did not commit its exact workspace assignment")
    verify_profile_network(peer_instance)
    peer_workspace_evidence = verify_profile_workspace_service(
        peer_instance, owner_uid, peer_workspace, allow_proc_inconclusive=True)
    require(peer_workspace_evidence["unit"].get("ActiveState") == "active",
            "peer profile workspace process did not reach its active installed unit")
    require_public_unbootstrap_refusal_while_active((instance, peer_instance))

    reassigned_workspace = pathlib.Path(tempfile.mkdtemp(
        prefix="lm-profile-public-reassigned-workspace-", dir="/tmp"))
    os.chmod(reassigned_workspace, 0o700)
    reassigned_info = os.lstat(reassigned_workspace)
    require(reassigned_info.st_uid == owner_uid
            and stat.S_IMODE(reassigned_info.st_mode) == 0o700,
            "public reassignment workspace fixture has unsafe ownership or mode")
    denied_workspace = pathlib.Path(tempfile.mkdtemp(
        prefix="lm-profile-public-denied-workspace-", dir="/tmp"))
    os.chmod(denied_workspace, 0o700)
    denied_info = os.lstat(denied_workspace)
    require(denied_info.st_uid == owner_uid
            and stat.S_IMODE(denied_info.st_mode) == 0o700
            and not any(denied_workspace.iterdir()),
            "active-reassignment refusal fixture has unsafe identity or contents")
    PROFILE_QUALIFICATION_PHASE = "profile_public_workspace_reassignment"
    if workspace_coherence_failure is None:
        instance = qualify_public_workspace_reassignment(
            instance, peer_instance, workspace, reassigned_workspace, denied_workspace,
            workspace_token, persistence_marker, persistence_value, env, sha)
        workspace = reassigned_workspace
        workspace_marker = workspace / ".profile-guest-fixture"
        workspace_token = "workspace-b-token"
    else:
        print("profile_public_workspace_reassign=NOT_RUN "
              "prerequisite=workspace-coherence-or-persistence-failed", flush=True)
    denied_workspace.rmdir()

    first_marker = create_workspace_marker(
        workspace, name=PROFILE_NAME, owner_uid=owner_uid)
    peer_marker = None
    try:
        peer_marker = create_workspace_marker(
            peer_workspace, name=PROFILE_PEER_NAME, owner_uid=owner_uid)
        PROFILE_QUALIFICATION_PHASE = "profile_cross_isolation_probes"
        qualify_cross_profile_isolation(
            instance, peer_instance, workspace, peer_workspace,
            first_marker, peer_marker)
    finally:
        marker_cleanup_errors = []
        for marker_workspace, marker in (
                (workspace, first_marker), (peer_workspace, peer_marker)):
            if marker is None:
                continue
            try:
                remove_workspace_marker(marker_workspace, marker, owner_uid)
            except BaseException as error:  # noqa: BLE001 - attempt both exact fixture cleanups
                marker_cleanup_errors.append(error)
        if marker_cleanup_errors:
            raise RuntimeError(
                f"workspace isolation marker cleanup failed for "
                f"{len(marker_cleanup_errors)} exact fixture(s)") from marker_cleanup_errors[0]

    shutdown_profile_qualification(
        instance, peer_instance, workspace_marker, workspace_token, mapping_path, env, sha)
    with profile_acceptance_stage(
            "populated_mcp_update",
            reason=("protected settings, ticket bytes, disk, and workspace persisted across "
                    "existing control-recovery transitions and a distinct-SHA runtime update "
                    "with the same MCP bundle; different-bundle compatibility NOT TESTED"),
            report_timing=False):
        instance = qualify_populated_mcp_store_update(
            instance, workspace, sha, mcp_ticket_store, env,
            recovery_workspace_marker=(
                workspace_marker if workspace_coherence_failure is None
                and workspace_persistence_post_failure is None else None),
            recovery_workspace_token=(
                workspace_token if workspace_coherence_failure is None
                and workspace_persistence_post_failure is None else None))

    finish_profile_functional_acceptance(profile_functional_started)
    qualify_public_profile_control_teardown(
        sha=sha, profile_names=PROFILE_QUALIFICATION_NAMES,
        workspace_paths=[original_workspace, workspace, peer_workspace, reassigned_workspace])


def main() -> int:
    global PROFILE_JOB_MODE, PROFILE_STAGE_REPORT_PATH
    if sys.argv[1:] == ["--cleanup-host-fixtures"]:
        if os.getuid() == 0:
            print("host fixture cleanup must run as the enrolled non-root owner",
                  file=sys.stderr)
            return 2
        owner_uid = os.getuid()
        if os.path.lexists(PROFILE_PROBE_MARKER_ROOT):
            authorization = subprocess.run(["/usr/bin/sudo", "-v"], check=False)
            if authorization.returncode:
                print("host fixture cleanup requires administrator authorization",
                      file=sys.stderr)
                return 2
        try:
            removed = cleanup_restricted_authorization_probe_accounts(owner_uid)
        except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as error:
            print(f"host acceptance fixture cleanup refused: {error}", file=sys.stderr)
            return 1
        print(f"host acceptance probe fixtures cleaned: accounts_removed={removed}")
        return 0
    sha = os.environ.get("GITHUB_SHA", "")
    if not SHA_RE.fullmatch(sha):
        print("profile qualification requires GITHUB_SHA", file=sys.stderr)
        return 2
    if sys.argv[1:] == ["--cleanup"]:
        failures = []
        cleanup_started = time.monotonic()
        try:
            cleanup_timer = STAGE_REPORTING.StageTimer()
            with gha_group("Disposable profile cleanup"):
                try:
                    with cleanup_timer.timed_stage(Stage.PROFILE_FINAL_CLEANUP):
                        cleanup_registered_profiles(os.getuid(), sha, reporter=cleanup_timer)
                except BaseException as error:  # noqa: BLE001 - retain the ownership receipt
                    detail = SINGLETON_CI.sanitize_diagnostic_output(str(error))[:500]
                    failures.append(f"registered:{type(error).__name__}:{detail}")
            if failures:
                raise RuntimeError("; ".join(failures))
            record_profile_stage(
                "cleanup", "PASS", reason="final cleanup confirmed stopped services",
                duration_ms=max(0, round((time.monotonic() - cleanup_started) * 1000)))
            emit_profile_terminal_summary()
            write_profile_step_summary(fallback=True)
            return 0
        except BaseException as error:  # noqa: BLE001 - cleanup is an explicit hosted gate
            record_profile_stage(
                "cleanup", "FAIL", reason=f"{type(error).__name__}: {error}",
                duration_ms=max(0, round((time.monotonic() - cleanup_started) * 1000)))
            detail = SINGLETON_CI.sanitize_diagnostic_output(str(error))[:500]
            print(f"profile_cleanup=FAIL error={type(error).__name__}: {detail}",
                  file=sys.stderr, flush=True)
            if os.environ.get("GITHUB_ACTIONS") == "true":
                print("::error title=VM profile cleanup failed::"
                      "Disposable workspace/profile services did not stop cleanly.", flush=True)
            emit_profile_terminal_summary()
            write_profile_step_summary(fallback=True)
            return 1

    args = sys.argv[1:]
    enrolled_modes = ("--enrolled-profile", "--enrolled-workspace-services")
    enrolled = bool(args and args[0] in enrolled_modes)
    service_only = args in (["--workspace-services-only"],) or (
        bool(args) and args[0] in ("--workspace-services-only",
                                   "--enrolled-workspace-services"))
    if enrolled:
        if len(args) != 3 or args[1] != "--stage-report":
            print("enrolled qualification requires a validated stage-report path",
                  file=sys.stderr)
            return 2
        try:
            PROFILE_STAGE_REPORT_PATH = validate_stage_report_path(args[2])
        except (OSError, ValueError) as error:
            print(f"invalid enrolled stage-report path ({type(error).__name__})",
                  file=sys.stderr)
            return 2
    elif args not in ([], ["--workspace-services-only"]):
        print("unsupported hosted profile qualification argument", file=sys.stderr)
        return 2

    PROFILE_JOB_MODE = "workspace-services-only" if service_only else "named-profile"
    exit_status = 0
    stage_report_written_early = False
    previous_sigterm_handler = None

    def write_enrolled_timeout_stage_report() -> None:
        nonlocal stage_report_written_early
        if not enrolled or PROFILE_STAGE_REPORT_PATH is None or stage_report_written_early:
            return
        stage = "workspace_services" if service_only else "profile_functional"
        record_profile_stage(
            stage, "FAIL",
            reason="enrolled qualification was interrupted by its parent deadline",
            duration_ms=None)
        if "cleanup" not in PROFILE_SUMMARY_STAGES:
            record_profile_stage(
                "cleanup", "NOT RUN",
                reason="always-run workflow cleanup must verify interrupted qualification",
                duration_ms=None)
        try:
            _write_stage_report(PROFILE_STAGE_REPORT_PATH)
        except (OSError, ValueError) as error:
            print(f"profile_timeout_stage_report=unavailable ({type(error).__name__})",
                  file=sys.stderr, flush=True)
        else:
            stage_report_written_early = True

    def enrolled_sigterm(signum: int, _frame) -> None:
        try:
            write_enrolled_timeout_stage_report()
        finally:
            raise SystemExit(128 + signum)

    if enrolled:
        previous_sigterm_handler = signal.getsignal(signal.SIGTERM)
        signal.signal(signal.SIGTERM, enrolled_sigterm)
    try:
        if enrolled:
            qualification_enrolled(service_only=service_only)
        elif service_only:
            qualification(service_only=True)
        else:
            qualification()
        if not enrolled:
            exit_status = 0
    except BaseException as error:  # noqa: BLE001 - retain evidence but stop a started guest
        exit_status = 1
        if (enrolled and isinstance(error, SystemExit)
                and error.code == 128 + signal.SIGTERM):
            write_enrolled_timeout_stage_report()
        if (PROFILE_QUALIFICATION_PHASE == Stage.PROFILE_PREFLIGHT.value
                and "preflight" not in PROFILE_SUMMARY_STAGES):
            record_profile_stage(
                "preflight", "FAIL", reason=f"{type(error).__name__}: {error}")
        if (PROFILE_JOB_MODE == "named-profile"
                and PROFILE_SUMMARY_STAGES.get("profile_vm_start", {}).get("status") == "PASS"
                and "profile_functional" not in PROFILE_SUMMARY_STAGES
                and _mandatory_functional_failure() is None):
            record_profile_stage(
                "profile_functional", "FAIL",
                reason=f"{type(error).__name__} during {PROFILE_QUALIFICATION_PHASE}")
        try:
            report_profile_startup_diagnostics(error)
        except BaseException as diagnostic_error:  # noqa: BLE001 - never mask the startup failure
            print(f"profile_diagnostics=FAIL error={type(diagnostic_error).__name__}",
                  file=sys.stderr, flush=True)
        detail = SINGLETON_CI.sanitize_diagnostic_output(str(error))[:500]
        print(f"named_profile_kvm_qualification=FAIL error={type(error).__name__}: {detail}",
              file=sys.stderr, flush=True)
    finally:
        if PROFILE_STARTED:
            cleanup_started = time.monotonic()
            cleanup_failed = False
            cleanup_timer = STAGE_REPORTING.StageTimer()
            with gha_group("Disposable profile cleanup"):
                try:
                    with cleanup_timer.timed_stage(Stage.PROFILE_FINAL_CLEANUP):
                        cleanup_registered_profiles(
                            os.getuid(), sha, reporter=cleanup_timer)
                except BaseException as error:  # noqa: BLE001 - retain ownership receipt
                    cleanup_failed = True
                    detail = SINGLETON_CI.sanitize_diagnostic_output(str(error))[:500]
                    print(f"profile_cleanup=FAIL error={type(error).__name__}: {detail}",
                          file=sys.stderr, flush=True)
            record_profile_stage(
                "cleanup", "FAIL" if cleanup_failed else "PASS",
                reason=("one or more cleanup operations failed" if cleanup_failed
                        else "cleanup attempted for started disposable profiles"),
                duration_ms=max(0, round((time.monotonic() - cleanup_started) * 1000)))
            if cleanup_failed:
                exit_status = 1
        elif "cleanup" not in PROFILE_SUMMARY_STAGES:
            if PROFILE_VERIFIED_SHUTDOWN_DURATION_MS is not None:
                record_profile_stage(
                    "cleanup", "PASS",
                    reason="profile services stopped and runtime state verified",
                    duration_ms=PROFILE_VERIFIED_SHUTDOWN_DURATION_MS)
            else:
                record_profile_stage(
                    "cleanup", "NOT RUN",
                    reason="no started services; always-run cleanup performs final verification",
                    duration_ms=None)
        emit_profile_terminal_summary()
        if PROFILE_STAGE_REPORT_PATH is not None and not stage_report_written_early:
            try:
                _write_stage_report(PROFILE_STAGE_REPORT_PATH)
            except (OSError, ValueError) as error:
                print(f"profile_stage_report=unavailable ({type(error).__name__})",
                      file=sys.stderr, flush=True)
        elif not enrolled:
            if exit_status:
                if PROFILE_JOB_MODE == "named-profile" and PROFILE_PROC_SECURITY_FAILED:
                    print("::error title=VM profile security acceptance failed::"
                          "Workspace proc observer acceptance did not pass.", flush=True)
                elif os.environ.get("GITHUB_ACTIONS") == "true":
                    print("::error title=VM workspace/profile acceptance failed::"
                          "See bounded diagnostics and stage summary.", flush=True)
            write_profile_step_summary()
        if previous_sigterm_handler is not None:
            signal.signal(signal.SIGTERM, previous_sigterm_handler)
    return exit_status


if __name__ == "__main__":
    raise SystemExit(main())

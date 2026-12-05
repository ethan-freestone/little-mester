#!/usr/bin/env python3
"""Bounded CI-only diagnostic for the named-profile workspace procfs mount.

This helper is copied to a root-owned, per-run path before it is invoked. Its
service mode calls the installed signed profile-control entrypoint, which in
turn calls the selected runtime's existing bootstrap. The only interception is
at the existing bootstrap syscall boundary: PID 1 exits immediately after the
fresh procfs mount returns, before the workspace bind, pivot, or daemon exec.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import pathlib
import platform
import pwd
import re
import socket
import stat
import subprocess
import sys
from typing import Any


SCHEMA_VERSION = 1
PROFILE_NAME = "ci-profile"
CONTROL_HELPER = pathlib.Path("/usr/libexec/little-mester-vm/profile-control")
RUNTIME_ROOT = pathlib.Path("/run/little-mester-vm-wsdiag")
SYSTEMD_RUNTIME = pathlib.Path("/run/systemd/system")
SANDBOX_PROPERTIES = (
    "User", "Group", "SupplementaryGroups",
    "DynamicUser", "UMask", "SecureBits", "NoNewPrivileges",
    "CapabilityBoundingSet", "AmbientCapabilities",
    "PrivateTmp", "PrivateDevices", "PrivateUsers", "PrivateNetwork", "PrivateIPC",
    "PrivateMounts", "ProtectHome", "ProtectSystem", "RootDirectory",
    "RootDirectoryStartOnly", "RootImage", "MountAPIVFS",
    "ProtectKernelTunables", "ProtectKernelModules", "ProtectControlGroups",
    "ProtectKernelLogs", "ProtectClock", "ProtectHostname",
    "ProtectProc", "ProcSubset", "RestrictSUIDSGID", "RestrictFileSystems",
    "LockPersonality", "ExecPaths", "NoExecPaths",
    "RestrictAddressFamilies", "RestrictNamespaces", "RestrictRealtime",
    "SystemCallFilter", "SystemCallErrorNumber", "SystemCallArchitectures",
    "SystemCallLog", "AppArmorProfile", "SELinuxContext",
    "MemoryDenyWriteExecute", "DevicePolicy", "DeviceAllow", "BindPaths",
    "BindReadOnlyPaths", "TemporaryFileSystem", "InaccessiblePaths",
    "ReadWritePaths", "ReadOnlyPaths",
)
PATH_PROPERTIES = frozenset(("BindPaths", "BindReadOnlyPaths", "ReadWritePaths",
                             "ReadOnlyPaths", "DeviceAllow", "TemporaryFileSystem",
                             "InaccessiblePaths", "ExecPaths", "NoExecPaths",
                             "RootDirectory", "RootImage",
                             "AppArmorProfile", "SELinuxContext"))
SYSTEMCALL_PROPERTIES = frozenset(("SystemCallFilter", "SystemCallErrorNumber",
                                   "SystemCallArchitectures", "SystemCallLog"))
SYSTEMCALL_VALUE_RE = re.compile(r"[A-Za-z0-9_@! .,+:~=/\-]{0,4096}\Z")

VARIANT_OVERRIDES: dict[str, dict[str, str]] = {
    "kernel-tunables-no": {"ProtectKernelTunables": "no"},
    "kernel-modules-no": {"ProtectKernelModules": "no"},
    "kernel-tunables-modules-no": {
        "ProtectKernelTunables": "no", "ProtectKernelModules": "no",
    },
}
RUN_ROLES: dict[str, tuple[str, ...]] = {
    "kernel-tunables-no": ("baseline", "candidate", "baseline-after"),
    "kernel-modules-no": ("baseline", "candidate", "baseline-after"),
    "kernel-tunables-modules-no": ("baseline", "candidate", "baseline-after"),
}
WORKSPACE_IDENTITY_ERROR_CODES = frozenset({
    "workspace-path-invalid", "workspace-path-mismatch", "workspace-owner-mismatch",
    "workspace-record-invalid", "workspace-record-mismatch",
    "workspace-filesystem-identity-mismatch", "workspace-directory-unsafe",
    "workspace-directory-mode-invalid", "workspace-directory-not-empty",
    "workspace-directory-unavailable", "workspace-service-view-invalid",
})
PROBE_ERROR_CODES = frozenset({
    "invalid-input", "unsafe-helper", "control-module-load-failed",
    "profile-mapping-unavailable", "profile-workspace-unavailable",
    "profile-runtime-unavailable", "profile-owner-unavailable",
    "profile-unit-invalid",
    "production-units-active", "production-unit-state-unavailable",
    "unit-collision", "unit-template-drift", "systemd-unavailable", "sandbox-mismatch",
    "probe-result-missing", "probe-result-invalid", "probe-event-invalid",
    "cleanup-failed", "production-files-changed", "artifact-write-failed",
    "runner-not-hosted", "host-not-ubuntu-2404", "runtime-sha-mismatch",
    "probe-exec-attempted", "probe-returned-without-event", "unit-start-failed",
}) | WORKSPACE_IDENTITY_ERROR_CODES
HARNESS_ERROR_CODES = PROBE_ERROR_CODES | frozenset({
    "harness-failed", "profile-setup-failed", "production-unit-state-changed",
    "production-sandbox-changed",
})

BOOTSTRAP_STAGE_OPERATION = {
    "unshare-user-namespace": "unshare(CLONE_NEWUSER)",
    "unshare-mount-pid-network-namespaces": "unshare(CLONE_NEWNS|CLONE_NEWPID|CLONE_NEWNET)",
    "make-mount-tree-private": "mount",
    "bind-minimal-root": "mount",
    "mount-readonly-procfs": "mount",
    "bind-assigned-workspace": "mount",
    "pivot-root": "pivot_root",
    "make-old-root-slave": "mount",
    "detach-old-root": "umount2(MNT_DETACH)",
    "drop-capability-bounding-set": "prctl",
    "set-exec-capabilities": "capset",
    "set-no-new-privileges": "prctl",
}
TARGET_STAGE = "mount-readonly-procfs"
MAX_EVENT_BYTES = 12 * 1024
MAX_RESULT_BYTES = 64 * 1024
ERRNO_NAME_RE = re.compile(r"[A-Z][A-Z0-9_]{0,31}\Z")
SHA_RE = re.compile(r"[0-9a-f]{40}\Z")
SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
UNIT_PART_RE = re.compile(r"[a-z0-9-]{1,48}\Z")
SAFE_VERSION_RE = re.compile(r"[A-Za-z0-9 .()_+:-]{1,160}\Z")
SAFE_SYSTEMD_VALUE_RE = re.compile(r"[A-Za-z0-9_ .,+:~\-]{0,8192}\Z")
RUNNER_ARCHITECTURES = {"X64": "x86_64", "ARM64": "aarch64"}
OWNERSHIP_SCHEMA_VERSION = 1
SOCKET_OWNERSHIP_LIMIT = 4096
DOCUMENTED_UNIT_DIFFERENCES = [
    "unit-name", "Description", "ExecStart", "ExecStartPost-omitted",
    "ExecStart-diagnostic-root-bootstrap-matches-production-root",
    "RemainAfterExit=yes", "StandardOutput=null", "StandardError=null",
]
# Production and diagnostic ExecStart commands differ, but both workspace
# units intentionally retain blank User/Group properties: the production
# bootstrap also begins as root before the mapped namespace daemon handoff.
MOUNT_REFUSAL_RE = re.compile(
    r"workspace bootstrap stage=([a-z0-9-]{1,64}) syscall=([A-Za-z0-9_()|]+) "
    r"failed errno=([0-9]{1,4}) \(([A-Z][A-Z0-9_]{0,31})\)\Z")


class ProbeError(RuntimeError):
    """A fixed, safe diagnostic harness refusal."""

    def __init__(self, code: str):
        if code not in PROBE_ERROR_CODES:
            raise ValueError("unknown fixed probe error")
        self.code = code
        super().__init__(code)


def _require(condition: bool, code: str) -> None:
    if not condition:
        raise ProbeError(code)


def validate_variant(variant: str) -> str:
    if not isinstance(variant, str) or variant not in VARIANT_OVERRIDES:
        raise ProbeError("invalid-input")
    return variant


def validate_role(variant: str, role: str) -> str:
    validate_variant(variant)
    if role not in RUN_ROLES[variant]:
        raise ProbeError("invalid-input")
    return role


def runner_architecture_matches(runner_arch: str, machine: str) -> bool:
    """Compare GitHub's RUNNER_ARCH enum with the kernel uname machine name."""
    return RUNNER_ARCHITECTURES.get(runner_arch) == machine


def unit_name(run_id: str, attempt: str, variant: str, role: str) -> str:
    validate_role(variant, role)
    if (not isinstance(run_id, str) or not re.fullmatch(r"[1-9][0-9]{0,19}", run_id)
            or not isinstance(attempt, str)
            or not re.fullmatch(r"[1-9][0-9]{0,5}", attempt)):
        raise ProbeError("invalid-input")
    for value in (variant, role):
        if UNIT_PART_RE.fullmatch(value) is None:
            raise ProbeError("invalid-input")
    return f"little-mester-vm-wsdiag-{run_id}-{attempt}-{variant}-{role}.service"


def stage_root(run_id: str, attempt: str, variant: str) -> pathlib.Path:
    validate_variant(variant)
    if (re.fullmatch(r"[1-9][0-9]{0,19}", str(run_id)) is None
            or re.fullmatch(r"[1-9][0-9]{0,5}", str(attempt)) is None):
        raise ProbeError("invalid-input")
    return RUNTIME_ROOT / f"{run_id}-{attempt}-{variant}"


def parse_mount_refusal(message: str) -> dict[str, Any]:
    match = MOUNT_REFUSAL_RE.fullmatch(message)
    if match is None:
        raise ProbeError("probe-event-invalid")
    stage, operation, raw_errno, raw_name = match.groups()
    number = int(raw_errno)
    expected = BOOTSTRAP_STAGE_OPERATION.get(stage)
    if expected is None or operation != expected or not 1 <= number <= 4095:
        raise ProbeError("probe-event-invalid")
    expected_name = errno.errorcode.get(number, "UNKNOWN")
    if raw_name != expected_name or ERRNO_NAME_RE.fullmatch(raw_name) is None:
        raise ProbeError("probe-event-invalid")
    return {"stage": stage, "operation": operation, "errno": number,
            "errno_name": raw_name}


def _safe_child_state(value: Any, *, depth: int = 0) -> bool:
    if depth > 7:
        return False
    if value is None or type(value) in (bool, int):
        return type(value) is not int or 0 <= value <= 2**63 - 1
    if isinstance(value, str):
        return (len(value) <= 512 and not any(ord(char) < 32 for char in value)
                and "/" not in value and "\\" not in value)
    if isinstance(value, list):
        return len(value) <= 128 and all(_safe_child_state(item, depth=depth + 1)
                                         for item in value)
    if isinstance(value, dict):
        return (len(value) <= 64
                and all(isinstance(key, str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", key)
                        and _safe_child_state(item, depth=depth + 1)
                        for key, item in value.items()))
    return False


def validate_probe_event(event: Any) -> dict[str, Any]:
    if type(event) is not dict or set(event) != {
            "schema_version", "event", "stage", "operation", "errno", "errno_name",
            "original_mount_returned", "child_state", "child_state_timing", "reason"}:
        raise ProbeError("probe-event-invalid")
    if event.get("schema_version") != SCHEMA_VERSION:
        raise ProbeError("probe-event-invalid")
    kind = event.get("event")
    if kind not in ("syscall-refused", "exec-refused", "target-mount-succeeded",
                    "harness-refused"):
        raise ProbeError("probe-event-invalid")
    if not _safe_child_state(event.get("child_state")):
        raise ProbeError("probe-event-invalid")
    if len(json.dumps(event, separators=(",", ":")).encode("ascii", "strict")) > MAX_EVENT_BYTES:
        raise ProbeError("probe-event-invalid")
    if kind == "target-mount-succeeded":
        if (event.get("stage") != TARGET_STAGE or event.get("operation") != "mount"
                or event.get("errno") is not None or event.get("errno_name") is not None
                or event.get("original_mount_returned") is not True
                or event.get("child_state_timing") != "before-original-mount"
                or event.get("reason") is not None):
            raise ProbeError("probe-event-invalid")
    elif kind == "exec-refused":
        if (event.get("stage") != "daemon-exec" or event.get("operation") != "execve"
                or event.get("errno") is not None or event.get("errno_name") is not None
                or event.get("original_mount_returned") is not False
                or event.get("child_state_timing") != "not-captured"
                or event.get("reason") != "daemon-exec-blocked"):
            raise ProbeError("probe-event-invalid")
    elif kind == "harness-refused":
        if (event.get("stage") != TARGET_STAGE or event.get("operation") != "mount"
                or event.get("errno") is not None or event.get("errno_name") is not None
                or event.get("original_mount_returned") is not False
                or event.get("child_state_timing") != "not-captured"
                or event.get("reason") != "target-mount-call-shape-mismatch"):
            raise ProbeError("probe-event-invalid")
    else:
        stage = event.get("stage")
        operation = event.get("operation")
        number = event.get("errno")
        name = event.get("errno_name")
        if (stage not in BOOTSTRAP_STAGE_OPERATION
                or operation != BOOTSTRAP_STAGE_OPERATION[stage]
                or type(number) is not int or not 1 <= number <= 4095
                or name != errno.errorcode.get(number, "UNKNOWN")
                or event.get("original_mount_returned") is not False
                or event.get("child_state_timing") != "after-syscall-refusal"
                or event.get("reason") is not None):
            raise ProbeError("probe-event-invalid")
    return event


def make_mount_interceptor(policy, *, write_event, child_state, exit_child=os._exit):
    """Wrap the real mount and cut PID 1 off immediately after target success."""
    original_mount = policy._mount

    def diagnostic_mount(source, target, kind, flags, *, bootstrap_step):
        if (bootstrap_step not in BOOTSTRAP_STAGE_OPERATION
                or BOOTSTRAP_STAGE_OPERATION[bootstrap_step] != "mount"):
            raise RuntimeError("diagnostic observed unknown mount stage")
        if bootstrap_step != TARGET_STAGE:
            return original_mount(source, target, kind, flags, bootstrap_step=bootstrap_step)
        expected_target = policy.RUNTIME_ROOT / "proc"
        if (source != "proc" or pathlib.Path(target) != expected_target
                or kind != "proc" or int(flags) != 15):
            write_event({
                "schema_version": SCHEMA_VERSION, "event": "harness-refused",
                "stage": TARGET_STAGE, "operation": "mount", "errno": None,
                "errno_name": None, "original_mount_returned": False,
                "child_state": {"diagnostics": "target-call-shape-mismatch"},
                "child_state_timing": "not-captured",
                "reason": "target-mount-call-shape-mismatch",
            })
            raise RuntimeError("diagnostic procfs mount call differed from fixed contract")
        # Sample only before the real call. After it returns, write the event
        # and exit without any further procfs reads or bootstrap work.
        state = child_state(policy)
        # Success is recorded only after the unchanged implementation returns.
        original_mount(source, target, kind, flags, bootstrap_step=bootstrap_step)
        write_event({
            "schema_version": SCHEMA_VERSION, "event": "target-mount-succeeded",
            "stage": TARGET_STAGE, "operation": "mount", "errno": None,
            "errno_name": None, "original_mount_returned": True,
            "child_state": state, "child_state_timing": "before-original-mount",
            "reason": None,
        })
        exit_child(0)
        raise RuntimeError("diagnostic child exit function returned")

    return diagnostic_mount


def read_event_bytes(payload: bytes) -> dict[str, Any] | None:
    if not isinstance(payload, bytes) or len(payload) > MAX_EVENT_BYTES + 2:
        raise ProbeError("probe-event-invalid")
    if not payload:
        return None
    if not payload.endswith(b"\n"):
        raise ProbeError("probe-event-invalid")
    records = payload[:-1].split(b"\n")
    if len(records) != 1:
        raise ProbeError("probe-event-invalid")
    try:
        value = json.loads(records[0].decode("ascii"))
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ProbeError("probe-event-invalid") from error
    return validate_probe_event(value)


def render_diagnostic_unit(production: bytes, *, command: list[str]) -> bytes:
    """Retain the generated sandbox, replacing only the diagnostic lifecycle."""
    try:
        text = production.decode("ascii")
    except UnicodeError as error:
        raise ProbeError("unit-template-drift") from error
    lines = text.splitlines()
    start_lines = [index for index, line in enumerate(lines) if line.startswith("ExecStart=")]
    post_lines = [index for index, line in enumerate(lines) if line.startswith("ExecStartPost=")]
    if len(start_lines) != 1 or len(post_lines) != 1 or "Type=notify" not in lines:
        raise ProbeError("unit-template-drift")
    if not command or any(not isinstance(item, str) or not item
                          or any(char.isspace() for char in item) for item in command):
        raise ProbeError("invalid-input")
    rendered = []
    for index, line in enumerate(lines):
        if index == start_lines[0]:
            rendered.append("ExecStart=" + " ".join(command))
        elif index == post_lines[0]:
            continue
        elif line.startswith("Description="):
            rendered.append("Description=Bounded workspace sandbox diagnostic")
        else:
            rendered.append(line)
    rendered.extend(("RemainAfterExit=yes", "StandardOutput=null", "StandardError=null"))
    return ("\n".join(rendered) + "\n").encode("ascii")


def render_override(variant: str) -> bytes | None:
    overrides = VARIANT_OVERRIDES[validate_variant(variant)]
    if not overrides:
        return None
    return ("[Service]\n" + "".join(
        f"{key}={value}\n" for key, value in overrides.items())).encode("ascii")


def _sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _lstat_regular(path: pathlib.Path, *, uid: int, mode: int, max_size: int) -> os.stat_result:
    try:
        info = os.lstat(path)
    except OSError as error:
        raise ProbeError("unsafe-helper") from error
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != uid or info.st_gid != 0 or stat.S_IMODE(info.st_mode) != mode
            or info.st_nlink != 1 or info.st_size < 1 or info.st_size > max_size):
        raise ProbeError("unsafe-helper")
    return info


def verify_self(expected_sha: str, run_id: str, attempt: str, variant: str) -> pathlib.Path:
    if SHA256_RE.fullmatch(expected_sha) is None:
        raise ProbeError("invalid-input")
    helper = pathlib.Path(__file__).resolve(strict=True)
    root = stage_root(run_id, attempt, variant)
    try:
        directory = os.lstat(root)
    except OSError as error:
        raise ProbeError("unsafe-helper") from error
    if (not stat.S_ISDIR(directory.st_mode) or stat.S_ISLNK(directory.st_mode)
            or directory.st_uid != 0 or directory.st_gid != 0
            or stat.S_IMODE(directory.st_mode) != 0o755):
        raise ProbeError("unsafe-helper")
    if helper != root / "probe.py":
        raise ProbeError("unsafe-helper")
    info = _lstat_regular(helper, uid=0, mode=0o555, max_size=256 * 1024)
    payload = helper.read_bytes()
    if len(payload) != info.st_size or _sha256(payload) != expected_sha:
        raise ProbeError("unsafe-helper")
    return helper


def _load_module(name: str, path: pathlib.Path):
    try:
        loader = importlib.machinery.SourceFileLoader(name, str(path))
        spec = importlib.util.spec_from_file_location(name, path, loader=loader)
        if spec is None or spec.loader is None:
            raise ProbeError("control-module-load-failed")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    except Exception as error:
        sys.modules.pop(name, None)
        if isinstance(error, ProbeError):
            raise
        raise ProbeError("control-module-load-failed") from error
    return module


def load_control():
    _lstat_regular(CONTROL_HELPER, uid=0, mode=0o755, max_size=4 * 1024 * 1024)
    return _load_module("ci_workspace_sandbox_installed_control", CONTROL_HELPER)


def _systemctl(argv: list[str], *, timeout: int = 15, capture: bool = True):
    try:
        result = subprocess.run(
            ["/usr/bin/systemctl", *argv], stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
            stderr=subprocess.PIPE if capture else subprocess.DEVNULL,
            timeout=timeout, check=False, text=True)
        if capture and (len(result.stdout.encode("utf-8", "replace")) > 256 * 1024
                        or len(result.stderr.encode("utf-8", "replace")) > 32 * 1024):
            raise ProbeError("systemd-unavailable")
        return result
    except (OSError, subprocess.SubprocessError) as error:
        raise ProbeError("systemd-unavailable") from error


def systemd_properties(unit: str) -> dict[str, str]:
    if not unit.endswith(".service") or re.fullmatch(r"[A-Za-z0-9_.@-]+\.service", unit) is None:
        raise ProbeError("invalid-input")
    result = _systemctl(["show", "--no-pager", *(f"--property={key}" for key in SANDBOX_PROPERTIES), unit])
    if result.returncode or len(result.stdout.encode("utf-8", "replace")) > 128 * 1024:
        raise ProbeError("systemd-unavailable")
    values: dict[str, str] = {}
    for line in result.stdout.splitlines():
        key, sep, value = line.partition("=")
        if not sep or key not in SANDBOX_PROPERTIES or key in values:
            raise ProbeError("systemd-unavailable")
        values[key] = value
    if set(values) != set(SANDBOX_PROPERTIES):
        raise ProbeError("systemd-unavailable")
    return values


def _safe_property_view(values: dict[str, str]) -> dict[str, Any]:
    view: dict[str, Any] = {}
    for key in SANDBOX_PROPERTIES:
        value = values[key]
        if len(value) > 16 * 1024 or any(ord(char) < 32 for char in value):
            raise ProbeError("systemd-unavailable")
        if key in PATH_PROPERTIES:
            view[key] = {"entries": len(value.split()), "sha256": _sha256(value.encode())}
        else:
            safe = (SYSTEMCALL_VALUE_RE.fullmatch(value) if key in SYSTEMCALL_PROPERTIES
                    else SAFE_SYSTEMD_VALUE_RE.fullmatch(value))
            if safe is None:
                raise ProbeError("systemd-unavailable")
            view[key] = value
    return view


def _safe_property_value(key: str, value: str) -> Any:
    if key in PATH_PROPERTIES:
        return {"entries": len(value.split()), "sha256": _sha256(value.encode())}
    return value


def _systemd_unit_provenance(unit: str) -> tuple[str, tuple[str, ...]]:
    if not unit.endswith(".service") or re.fullmatch(r"[A-Za-z0-9_.@-]+\.service", unit) is None:
        raise ProbeError("invalid-input")
    result = _systemctl(["show", "--no-pager", "--property=FragmentPath",
                         "--property=DropInPaths", unit])
    if result.returncode or len(result.stdout.encode("utf-8", "replace")) > 64 * 1024:
        raise ProbeError("systemd-unavailable")
    values: dict[str, str] = {}
    for line in result.stdout.splitlines():
        key, sep, value = line.partition("=")
        if not sep or key not in ("FragmentPath", "DropInPaths") or key in values:
            raise ProbeError("systemd-unavailable")
        values[key] = value
    if set(values) != {"FragmentPath", "DropInPaths"}:
        raise ProbeError("systemd-unavailable")
    fragment = values["FragmentPath"]
    paths = tuple(values["DropInPaths"].split())
    if (not fragment.startswith("/") or ".." in pathlib.PurePosixPath(fragment).parts
            or any(not item.startswith("/") or ".." in pathlib.PurePosixPath(item).parts
                   for item in paths)
            or len(paths) != len(set(paths))):
        raise ProbeError("systemd-unavailable")
    return fragment, paths


def _is_shared_service_dropin(value: str) -> bool:
    path = pathlib.Path(value)
    roots = {
        pathlib.Path("/etc/systemd/system"), pathlib.Path("/run/systemd/system"),
        pathlib.Path("/usr/lib/systemd/system"), pathlib.Path("/lib/systemd/system"),
        SYSTEMD_RUNTIME,
    }
    return (path.is_absolute() and str(path) == os.path.normpath(str(path))
            and path.parent.name == "service.d" and path.parent.parent in roots
            and path.name.endswith(".conf"))


def compare_unit_provenance(instance, unit: str, *, override_bytes: bytes | None) -> dict[str, Any]:
    """Reject name-scoped overlays other than the exact generated diagnostic files."""
    production_fragment, production_dropins = _systemd_unit_provenance(instance.workspace_unit)
    diagnostic_fragment, diagnostic_dropins = _systemd_unit_provenance(unit)
    expected_production_fragment = str(pathlib.Path("/etc/systemd/system") /
                                        instance.workspace_unit)
    expected_production_dropin = str(instance.workspace_dropin)
    expected_diagnostic_fragment = str(_unit_file_path(unit))
    expected_diagnostic_dropins = {
        str(_workspace_dropin_path(unit)),
    }
    if override_bytes is not None:
        expected_diagnostic_dropins.add(str(_dropin_paths(unit)[1]))

    production_shared = {path for path in production_dropins if _is_shared_service_dropin(path)}
    diagnostic_shared = {path for path in diagnostic_dropins if _is_shared_service_dropin(path)}
    production_named = set(production_dropins) - production_shared
    diagnostic_named = set(diagnostic_dropins) - diagnostic_shared
    matches = (
        production_fragment == expected_production_fragment
        and diagnostic_fragment == expected_diagnostic_fragment
        and production_named == {expected_production_dropin}
        and diagnostic_named == expected_diagnostic_dropins
        and production_shared == diagnostic_shared
    )
    return {
        "matches": matches,
        "production_fragment_verified": production_fragment == expected_production_fragment,
        "diagnostic_fragment_verified": diagnostic_fragment == expected_diagnostic_fragment,
        "production_named_dropins": len(production_named),
        "diagnostic_named_dropins": len(diagnostic_named),
        "shared_default_dropins": len(production_shared),
    }


def compare_sandbox(production: dict[str, str], diagnostic: dict[str, str],
                    variant: str, role: str) -> dict[str, Any]:
    overrides = VARIANT_OVERRIDES[variant] if role == "candidate" else {}
    differences = {}
    for key in SANDBOX_PROPERTIES:
        wanted = overrides.get(key, production[key])
        if diagnostic[key] != wanted:
            differences[key] = {
                "expected": _safe_property_value(key, wanted),
                "observed": _safe_property_value(key, diagnostic[key]),
            }
    return {"matches": not differences, "unexpected_differences": differences,
            "production": _safe_property_view(production),
            "diagnostic": _safe_property_view(diagnostic),
            "allowed_overrides": dict(overrides)}


def _snapshot_production_files(control, instance) -> dict[str, dict[str, Any]]:
    paths = {
        instance.vm_unit: pathlib.Path("/etc/systemd/system") / instance.vm_unit,
        instance.proxy_unit: pathlib.Path("/etc/systemd/system") / instance.proxy_unit,
        instance.workspace_unit: pathlib.Path("/etc/systemd/system") / instance.workspace_unit,
        instance.metrics_unit: pathlib.Path("/etc/systemd/system") / instance.metrics_unit,
        "workspace-dropin": instance.workspace_dropin,
    }
    expected = {
        instance.vm_unit: control._expected_unit_text(instance, role="vm"),
        instance.proxy_unit: control._expected_unit_text(instance, role="proxy"),
        instance.workspace_unit: control._expected_unit_text(instance, role="workspace"),
        instance.metrics_unit: control._expected_unit_text(instance, role="metrics"),
        "workspace-dropin": control._expected_workspace_dropin(instance),
    }
    snapshot: dict[str, dict[str, Any]] = {}
    for label, path in paths.items():
        info = _lstat_regular(path, uid=0, mode=0o644, max_size=1024 * 1024)
        data = path.read_bytes()
        if data != expected[label]:
            raise ProbeError("production-files-changed")
        snapshot[label] = {
            "sha256": _sha256(data), "device": info.st_dev, "inode": info.st_ino,
            "uid": info.st_uid, "gid": info.st_gid, "mode": stat.S_IMODE(info.st_mode),
            "nlink": info.st_nlink,
        }
    return snapshot


def _verify_production_files(control, instance, expected: dict[str, dict[str, Any]]) -> bool:
    try:
        actual = _snapshot_production_files(control, instance)
    except ProbeError:
        return False
    return actual == expected


def _write_root_file(path: pathlib.Path, payload: bytes, *, mode: int) -> None:
    parent = path.parent
    info = os.lstat(parent)
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != 0 or info.st_gid != 0):
        raise ProbeError("unsafe-helper")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        view = memoryview(payload)
        while view:
            count = os.write(fd, view)
            if count <= 0:
                raise ProbeError("unsafe-helper")
            view = view[count:]
        os.fchown(fd, 0, 0)
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)


def _read_limited(path: pathlib.Path, limit: int) -> bytes:
    info = _lstat_regular(path, uid=0, mode=0o644, max_size=limit)
    data = path.read_bytes()
    if len(data) != info.st_size or len(data) > limit:
        raise ProbeError("probe-result-invalid")
    return data


def _capture_runner_metadata(args) -> dict[str, str]:
    if args.runner_environment != "github-hosted":
        raise ProbeError("runner-not-hosted")
    if args.runner_label != "ubuntu-24.04":
        raise ProbeError("host-not-ubuntu-2404")
    if SHA_RE.fullmatch(args.source_sha) is None or SHA_RE.fullmatch(args.workflow_sha) is None:
        raise ProbeError("invalid-input")
    if args.merge_parent_sha != "not-applicable" and SHA_RE.fullmatch(args.merge_parent_sha) is None:
        raise ProbeError("invalid-input")
    if ((args.merge_parent_sha == "not-applicable" and args.source_sha != args.workflow_sha)
            or (args.merge_parent_sha != "not-applicable"
                and args.source_sha != args.merge_parent_sha)):
        raise ProbeError("invalid-input")
    try:
        release = pathlib.Path("/etc/os-release").read_text(encoding="ascii")
        uname = platform.uname()
        systemd = _systemctl(["--version"])
    except (OSError, UnicodeError, ProbeError) as error:
        raise ProbeError("host-not-ubuntu-2404") from error
    release_values = {}
    for line in release.splitlines():
        key, sep, value = line.partition("=")
        if sep and key in ("ID", "VERSION_ID"):
            release_values[key] = value.strip('"')
    if release_values != {"ID": "ubuntu", "VERSION_ID": "24.04"}:
        raise ProbeError("host-not-ubuntu-2404")
    if systemd.returncode or not systemd.stdout:
        raise ProbeError("systemd-unavailable")
    systemd_line = systemd.stdout.splitlines()[0].strip()
    if SAFE_VERSION_RE.fullmatch(systemd_line) is None:
        raise ProbeError("systemd-unavailable")
    kernel = uname.release
    machine = uname.machine
    if (not kernel or len(kernel) > 128 or re.fullmatch(r"[A-Za-z0-9._+-]+", kernel) is None
            or machine not in ("x86_64", "aarch64")
            or re.fullmatch(r"[A-Za-z0-9._+-]+", machine) is None):
        raise ProbeError("invalid-input")
    return {
        "runner_environment": "github-hosted", "runner_label": "ubuntu-24.04",
        "ubuntu_id": "ubuntu", "ubuntu_version": "24.04", "architecture": machine,
        "kernel_release": kernel, "systemd_version": systemd_line.replace(" ", "_"),
        "source_sha": args.source_sha, "workflow_sha": args.workflow_sha,
        "merge_parent_sha": args.merge_parent_sha,
    }


def _best_effort_runner_metadata(args) -> dict[str, str]:
    """Collect only bounded, allowlisted host metadata for failure artifacts."""
    metadata = {
        "runner_environment": ("github-hosted" if args.runner_environment == "github-hosted"
                               else "unavailable"),
        "runner_label": ("ubuntu-24.04" if args.runner_label == "ubuntu-24.04"
                         else "unavailable"),
        "ubuntu_id": "unavailable", "ubuntu_version": "unavailable",
        "architecture": "unavailable", "kernel_release": "unavailable",
        "systemd_version": "unavailable",
    }
    try:
        release = pathlib.Path("/etc/os-release").read_text(encoding="ascii")
        values = {}
        for line in release.splitlines():
            key, sep, value = line.partition("=")
            if sep and key in ("ID", "VERSION_ID"):
                values[key] = value.strip('"')
        if values.get("ID") == "ubuntu":
            metadata["ubuntu_id"] = "ubuntu"
        if (values.get("ID") == "ubuntu" and values.get("VERSION_ID") == "24.04"):
            metadata["ubuntu_version"] = "24.04"
    except Exception:
        pass
    try:
        uname = platform.uname()
        if (uname.machine in ("x86_64", "aarch64")
                and re.fullmatch(r"[A-Za-z0-9._+-]{1,64}", uname.machine)):
            metadata["architecture"] = uname.machine
        if (isinstance(uname.release, str) and len(uname.release) <= 128
                and re.fullmatch(r"[A-Za-z0-9._+-]+", uname.release)):
            metadata["kernel_release"] = uname.release
    except Exception:
        pass
    try:
        systemd = _systemctl(["--version"])
        first_line = systemd.stdout.splitlines()[0].strip() if systemd.stdout else ""
        if (systemd.returncode == 0 and SAFE_VERSION_RE.fullmatch(first_line) is not None):
            metadata["systemd_version"] = first_line.replace(" ", "_")
    except Exception:
        pass
    return metadata


def _build_service_argv(helper: pathlib.Path, *, args, role: str, unit: str,
                        result_path: pathlib.Path, context: dict[str, str]) -> list[str]:
    return [
        "/usr/bin/python3", "-B", "-I", str(helper), "--service",
        "--helper-sha", args.helper_sha, "--run-id", args.run_id, "--attempt", args.attempt,
        "--variant", args.variant, "--role", role, "--unit", unit,
        "--result", str(result_path), "--source-sha", context["source_sha"],
        "--workflow-sha", context["workflow_sha"], "--merge-parent-sha", context["merge_parent_sha"],
        "--runner-environment", context["runner_environment"],
        "--runner-label", context["runner_label"],
        "--architecture", context["architecture"], "--kernel-release", context["kernel_release"],
        "--systemd-version", context["systemd_version"], "--owner-uid", str(args.owner_uid),
    ]


def _service_unit_status(unit: str, *, expected_cgroup: str) -> dict[str, str]:
    result = _systemctl(["show", "--no-pager", "--property=LoadState", "--property=ActiveState",
                         "--property=SubState", "--property=MainPID", "--property=ControlGroup", unit])
    if result.returncode:
        raise ProbeError("systemd-unavailable")
    values = {}
    for line in result.stdout.splitlines():
        key, sep, value = line.partition("=")
        if sep and key in {"LoadState", "ActiveState", "SubState", "MainPID", "ControlGroup"}:
            if key in values:
                raise ProbeError("systemd-unavailable")
            values[key] = value
    if (values.get("LoadState") != "loaded"
            or not re.fullmatch(r"[0-9]{1,10}", values.get("MainPID", ""))
            or values.get("ControlGroup") not in ("", expected_cgroup)):
        raise ProbeError("systemd-unavailable")
    return values


def _cgroup_members(group: str) -> set[int]:
    relative = pathlib.PurePosixPath(group)
    if (not relative.is_absolute() or relative == pathlib.PurePosixPath("/")
            or ".." in relative.parts or not relative.is_relative_to("/system.slice")):
        raise ProbeError("cleanup-failed")
    root = pathlib.Path("/sys/fs/cgroup") / str(relative).lstrip("/")
    try:
        root_info = os.lstat(root)
    except FileNotFoundError:
        return set()
    if not stat.S_ISDIR(root_info.st_mode) or stat.S_ISLNK(root_info.st_mode):
        raise ProbeError("cleanup-failed")
    members: set[int] = set()
    count = 0
    for current, directories, _files in os.walk(root, followlinks=False):
        count += 1
        if count > 4096 or any((pathlib.Path(current) / name).is_symlink() for name in directories):
            raise ProbeError("cleanup-failed")
        procs = pathlib.Path(current) / "cgroup.procs"
        fd = os.open(procs, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            data = os.read(fd, 1024 * 1024 + 1)
        finally:
            os.close(fd)
        if len(data) > 1024 * 1024:
            raise ProbeError("cleanup-failed")
        for value in data.split():
            if not value.isdigit():
                raise ProbeError("cleanup-failed")
            members.add(int(value))
    return members


def _unit_jobs(unit: str) -> bool:
    result = _systemctl(["list-jobs", "--no-legend", "--no-pager", "--plain"])
    if result.returncode:
        raise ProbeError("systemd-unavailable")
    for line in result.stdout.splitlines():
        fields = line.split()
        if fields and fields[0].isdecimal() and len(fields) >= 4 and fields[1] == unit:
            return True
        if fields and (not fields[0].isdecimal()) and line.strip() != "No jobs running.":
            raise ProbeError("systemd-unavailable")
    return False


def _write_artifact(path: pathlib.Path, payload: dict[str, Any], *, owner_uid: int,
                    owner_gid: int) -> None:
    encoded = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    if len(encoded) > MAX_RESULT_BYTES:
        raise ProbeError("artifact-write-failed")
    try:
        parent = os.lstat(path.parent)
    except OSError as error:
        raise ProbeError("artifact-write-failed") from error
    if (not stat.S_ISDIR(parent.st_mode) or stat.S_ISLNK(parent.st_mode)
            or parent.st_uid != owner_uid):
        raise ProbeError("artifact-write-failed")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
    try:
        view = memoryview(encoded)
        while view:
            count = os.write(fd, view)
            if count <= 0:
                raise ProbeError("artifact-write-failed")
            view = view[count:]
        os.fchown(fd, owner_uid, owner_gid)
        os.fchmod(fd, 0o644)
        os.fsync(fd)
    finally:
        os.close(fd)


def _read_bounded_artifact(path: pathlib.Path, *, owner_uid: int,
                           owner_gid: int) -> bytes:
    try:
        before = os.lstat(path)
    except FileNotFoundError as error:
        raise ProbeError("probe-result-missing") from error
    except OSError as error:
        raise ProbeError("probe-result-invalid") from error
    if (not stat.S_ISREG(before.st_mode) or stat.S_ISLNK(before.st_mode)
            or before.st_uid != owner_uid or before.st_gid != owner_gid
            or stat.S_IMODE(before.st_mode) != 0o644 or before.st_nlink != 1
            or before.st_size < 1 or before.st_size > MAX_RESULT_BYTES):
        raise ProbeError("probe-result-invalid")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise ProbeError("probe-result-invalid") from error
    try:
        opened = os.fstat(fd)
        if ((opened.st_dev, opened.st_ino, opened.st_uid, opened.st_gid,
             opened.st_mode, opened.st_nlink, opened.st_size)
                != (before.st_dev, before.st_ino, before.st_uid, before.st_gid,
                    before.st_mode, before.st_nlink, before.st_size)):
            raise ProbeError("probe-result-invalid")
        payload = bytearray()
        while len(payload) <= MAX_RESULT_BYTES:
            chunk = os.read(fd, min(4096, MAX_RESULT_BYTES + 1 - len(payload)))
            if not chunk:
                break
            payload.extend(chunk)
        if len(payload) != before.st_size or len(payload) > MAX_RESULT_BYTES:
            raise ProbeError("probe-result-invalid")
        return bytes(payload)
    finally:
        os.close(fd)


def _result_file_path(instance, unit: str) -> pathlib.Path:
    leaf = f".lm-wsdiag-{unit.removesuffix('.service')}.json"
    if len(leaf) > 240 or re.fullmatch(r"\.[a-zA-Z0-9_.-]+\.json", leaf) is None:
        raise ProbeError("invalid-input")
    return instance.workspace_runtime / leaf


def _result_in_service_path(unit: str) -> str:
    leaf = f".lm-wsdiag-{unit.removesuffix('.service')}.json"
    if len(leaf) > 240 or re.fullmatch(r"\.[a-zA-Z0-9_.-]+\.json", leaf) is None:
        raise ProbeError("invalid-input")
    return "/run/profile/" + leaf


def _workspace_staging_directory(instance) -> pathlib.Path:
    name = instance.workspace_unit.removesuffix(".service") + "-staging"
    if re.fullmatch(r"[a-z0-9-]{1,160}", name) is None:
        raise ProbeError("profile-unit-invalid")
    return pathlib.Path("/run") / name


def _render_unit(control, instance, helper: pathlib.Path, args, role: str,
                 unit: str, result_service_path: str, context: dict[str, str]) -> bytes:
    production = control._expected_unit_text(instance, role="workspace")
    command = _build_service_argv(
        helper, args=args, role=role, unit=unit,
        result_path=pathlib.Path(result_service_path), context=context)
    return render_diagnostic_unit(production, command=command)


def _write_result_to_runtime(path: pathlib.Path, payload: dict[str, Any]) -> None:
    encoded = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    if len(encoded) > 32 * 1024:
        raise ProbeError("probe-result-invalid")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
    try:
        view = memoryview(encoded)
        while view:
            count = os.write(fd, view)
            if count <= 0:
                raise ProbeError("probe-result-invalid")
            view = view[count:]
        os.fchown(fd, 0, 0)
        os.fchmod(fd, 0o644)
        os.fsync(fd)
    finally:
        os.close(fd)


def _notify_ready() -> None:
    address = os.environ.get("NOTIFY_SOCKET", "")
    if not address or address[0] not in ("/", "@"):
        raise ProbeError("probe-result-invalid")
    if address.startswith("@"):
        address = "\0" + address[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
        notify.connect(address)
        notify.sendall(b"READY=1\nSTATUS=diagnostic handoff recorded")


def make_exec_guards(runtime_sha: str, *, runtime_root: pathlib.Path,
                     write_event, original_popen):
    """Allow only production's exact pinned-root version-preflight Popen."""
    if SHA_RE.fullmatch(runtime_sha) is None:
        raise ProbeError("runtime-sha-mismatch")
    runtime_root = pathlib.Path(runtime_root)
    if (not runtime_root.is_absolute() or str(runtime_root) != os.path.normpath(str(runtime_root))
            or ".." in runtime_root.parts):
        raise ProbeError("runtime-sha-mismatch")
    selected_executable = str(runtime_root / "usr/bin/virtiofsd")
    state = {"exec_attempted": False, "preflight_count": 0,
             "selected_executable": selected_executable}

    def deny_execve(_path, *_args, **_kwargs):
        state["exec_attempted"] = True
        write_event({
            "schema_version": SCHEMA_VERSION, "event": "exec-refused",
            "stage": "daemon-exec", "operation": "execve", "errno": None,
            "errno_name": None, "original_mount_returned": False,
            "child_state": {"diagnostics": "daemon-exec-blocked"},
            "child_state_timing": "not-captured", "reason": "daemon-exec-blocked",
        })
        raise RuntimeError("diagnostic execve guard refused")

    def guarded_popen(args_value, *popen_args, **popen_kwargs):
        argv = args_value if isinstance(args_value, (list, tuple)) else [args_value]
        exact_argv = (type(args_value) in (list, tuple) and not popen_args
                      and len(argv) == 2 and argv[0] == selected_executable
                      and argv[1] == "--version")
        exact_settings = popen_kwargs == {
            "stdin": subprocess.DEVNULL, "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE, "text": True,
        }
        if exact_argv and exact_settings:
            state["preflight_count"] += 1
            if state["preflight_count"] > 1:
                raise RuntimeError("diagnostic daemon preflight bound exceeded")
            return original_popen(args_value, *popen_args, **popen_kwargs)
        if any("virtiofsd" in str(item) for item in argv):
            state["exec_attempted"] = True
            write_event({
                "schema_version": SCHEMA_VERSION, "event": "exec-refused",
                "stage": "daemon-exec", "operation": "execve", "errno": None,
                "errno_name": None, "original_mount_returned": False,
                "child_state": {"diagnostics": "daemon-exec-blocked"},
                "child_state_timing": "not-captured", "reason": "daemon-exec-blocked",
            })
            raise RuntimeError("diagnostic daemon execution guard refused")
        raise RuntimeError("diagnostic Popen call is outside the fixed preflight contract")

    return deny_execve, guarded_popen, state


def _service_result_payload(*, args, context: dict[str, str], event, error_class: str | None,
                            runtime_sha: str, policy_sha: str, preflight_count: int,
                            systemd_sandbox: dict[str, Any] | None) -> dict[str, Any]:
    daemon_attempted = bool(event and event["event"] == "exec-refused")
    if daemon_attempted:
        outcome = "harness-error"
    elif event is None:
        outcome = "harness-error"
    elif event["event"] == "harness-refused":
        outcome = "harness-error"
    elif event["event"] == "target-mount-succeeded":
        outcome = "target-mount-succeeded"
    elif event["event"] == "syscall-refused" and event["stage"] == TARGET_STAGE:
        outcome = "target-mount-refused"
    else:
        outcome = "inconclusive"
    if event is not None and event.get("errno") is not None:
        error = (f"stage={event['stage']} syscall={event['operation']} "
                 f"errno={event['errno']} ({event['errno_name']})")
    elif event is not None and event["event"] == "exec-refused":
        error = "test-exec-guard-refused"
    elif event is not None and event["event"] == "harness-refused":
        error = event["reason"]
    elif event is not None:
        error = "target-mount-returned"
    else:
        error = "no-probe-event"
    return {
        "schema_version": SCHEMA_VERSION, "variant_id": args.variant,
        "role": args.role, "unit": args.unit, "source_sha": context["source_sha"],
        "workflow_sha": context["workflow_sha"], "merge_parent_sha": context["merge_parent_sha"],
        "runner": {key: context[key] for key in (
            "runner_environment", "runner_label", "ubuntu_id", "ubuntu_version",
            "architecture", "kernel_release", "systemd_version")},
        "runtime": {"selected_sha": runtime_sha, "workspace_policy_sha256": policy_sha},
        "mount": {
            "outcome": outcome,
            "stage": None if event is None else event["stage"],
            "operation": None if event is None else event["operation"],
            "errno": None if event is None else event["errno"],
            "errno_name": None if event is None else event["errno_name"],
            "error": error,
            "event": None if event is None else event["event"],
            "reason": None if event is None else event["reason"],
            "original_mount_returned": False if event is None else event["original_mount_returned"],
            "child_state": None if event is None else event["child_state"],
            "child_state_timing": None if event is None else event["child_state_timing"],
            "bootstrap_exception": error_class,
            "daemon_exec_attempted": daemon_attempted,
            "virtiofsd_version_preflight_count": preflight_count,
        },
        "effective_sandbox": systemd_sandbox,
        "unit_differences": list(DOCUMENTED_UNIT_DIFFERENCES),
        "cleanup": {"verified": False},
    }


def _validate_context_args(args) -> dict[str, str]:
    variant = validate_variant(args.variant)
    role = validate_role(variant, args.role)
    expected_unit = unit_name(args.run_id, args.attempt, variant, role)
    if args.unit != expected_unit:
        raise ProbeError("invalid-input")
    for name in ("source_sha", "workflow_sha"):
        if SHA_RE.fullmatch(getattr(args, name)) is None:
            raise ProbeError("invalid-input")
    if args.merge_parent_sha != "not-applicable" and SHA_RE.fullmatch(args.merge_parent_sha) is None:
        raise ProbeError("invalid-input")
    if ((args.merge_parent_sha == "not-applicable" and args.source_sha != args.workflow_sha)
            or (args.merge_parent_sha != "not-applicable"
                and args.source_sha != args.merge_parent_sha)):
        raise ProbeError("invalid-input")
    if args.runner_environment != "github-hosted" or args.runner_label != "ubuntu-24.04":
        raise ProbeError("runner-not-hosted")
    if type(args.owner_uid) is not int or not 1 <= args.owner_uid < 2**32:
        raise ProbeError("invalid-input")
    if (re.fullmatch(r"[A-Za-z0-9._+-]{1,64}", args.architecture) is None
            or re.fullmatch(r"[A-Za-z0-9._+-]{1,128}", args.kernel_release) is None
            or SAFE_VERSION_RE.fullmatch(args.systemd_version) is None):
        raise ProbeError("invalid-input")
    return {
        "runner_environment": args.runner_environment, "runner_label": args.runner_label,
        "ubuntu_id": "ubuntu", "ubuntu_version": "24.04", "architecture": args.architecture,
        "kernel_release": args.kernel_release, "systemd_version": args.systemd_version,
        "source_sha": args.source_sha, "workflow_sha": args.workflow_sha,
        "merge_parent_sha": args.merge_parent_sha,
    }


def service_main(args) -> int:
    _validated_profile_owner(args.owner_uid)
    helper = verify_self(args.helper_sha, args.run_id, args.attempt, args.variant)
    context = _validate_context_args(args)
    if os.geteuid() != 0 or os.getuid() != 0:
        raise ProbeError("unsafe-helper")
    if args.result != _result_in_service_path(args.unit):
        raise ProbeError("invalid-input")
    control = load_control()
    _core, mapping, instance = control._load_profile(
        PROFILE_NAME, owner_uid=args.owner_uid, verify_runtime=True)
    _verify_workspace_mapping_identity(
        mapping, instance, args.owner_uid, workspace_view=pathlib.Path("/workspace"))
    runtime_sha = mapping["runtime"]["sha"]
    if runtime_sha != context["workflow_sha"]:
        raise ProbeError("runtime-sha-mismatch")
    policy_path, policy_source = control._runtime_module_source(
        instance, "lib/vm/system-vm-workspace.py", mapping["runtime"]["manifest_sha256"])
    policy_sha = _sha256(policy_source)
    expected_runtime_root = pathlib.Path(control.PROFILE_VIRTIOFS_ROOT)
    if (expected_runtime_root != pathlib.Path("/usr/lib/little-mester-vm/virtiofs-root")
            or not expected_runtime_root.is_absolute()):
        raise ProbeError("runtime-sha-mismatch")
    try:
        control._verify_profile_virtiofs_root()
    except BaseException as error:
        raise ProbeError("runtime-sha-mismatch") from error
    event_read, event_write = os.pipe2(os.O_CLOEXEC)
    os.set_inheritable(event_write, True)
    event_state = {"write_failed": False}
    original_execve = os.execve
    original_popen = subprocess.Popen

    def write_event(value: dict[str, Any]) -> None:
        if type(value) is not dict or value.get("schema_version") != SCHEMA_VERSION:
            event_state["write_failed"] = True
            return
        value = dict(value)
        try:
            encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")
        except (TypeError, UnicodeError):
            event_state["write_failed"] = True
            return
        if len(encoded) > MAX_EVENT_BYTES:
            value["child_state"] = {"diagnostics": "bounded-state-exceeded"}
        try:
            validate_probe_event(value)
        except ProbeError:
            event_state["write_failed"] = True
            return
        data = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        if len(data) > MAX_EVENT_BYTES:
            event_state["write_failed"] = True
            return
        view = memoryview(data)
        try:
            while view:
                count = os.write(event_write, view)
                if count <= 0:
                    event_state["write_failed"] = True
                    return
                view = view[count:]
        except OSError:
            event_state["write_failed"] = True

    def bounded_child_state(policy) -> dict[str, Any]:
        try:
            value = policy._bootstrap_failure_state()
            if not _safe_child_state(value):
                return {"diagnostics": "unavailable"}
            return value
        except BaseException:
            return {"diagnostics": "unavailable"}

    deny_execve, guarded_popen, exec_state = make_exec_guards(
        runtime_sha, runtime_root=expected_runtime_root,
        write_event=write_event, original_popen=original_popen)

    original_policy_loader = control._workspace_policy

    def instrumented_policy(selected_instance):
        if selected_instance.runtime_sha != runtime_sha:
            raise ProbeError("runtime-sha-mismatch")
        policy = original_policy_loader(selected_instance)
        if pathlib.Path(policy.__file__).resolve() != policy_path.resolve():
            raise ProbeError("runtime-sha-mismatch")
        if _sha256(pathlib.Path(policy.__file__).read_bytes()) != policy_sha:
            raise ProbeError("runtime-sha-mismatch")
        if pathlib.Path(policy.RUNTIME_ROOT) != expected_runtime_root:
            raise ProbeError("runtime-sha-mismatch")
        original_syscall = policy._syscall

        def diagnostic_syscall(name, *call_args, bootstrap_step: str, operation=None):
            try:
                return original_syscall(name, *call_args, bootstrap_step=bootstrap_step,
                                        operation=operation)
            except policy.Refused as error:
                detail = parse_mount_refusal(str(error))
                state = bounded_child_state(policy)
                write_event({
                    "schema_version": SCHEMA_VERSION, "event": "syscall-refused",
                    **detail, "original_mount_returned": False, "child_state": state,
                    "child_state_timing": "after-syscall-refusal", "reason": None,
                })
                raise

        policy._syscall = diagnostic_syscall
        policy._mount = make_mount_interceptor(
            policy, write_event=write_event, child_state=bounded_child_state,
            exit_child=os._exit)
        return policy

    control._workspace_policy = instrumented_policy
    os.execve = deny_execve
    subprocess.Popen = guarded_popen
    error_class = None
    try:
        try:
            control._service_workspace(PROFILE_NAME)
        except BaseException as error:  # preserve safe class only; no exception text
            error_class = type(error).__name__
        finally:
            os.close(event_write)
        payload = bytearray()
        while len(payload) <= MAX_EVENT_BYTES:
            chunk = os.read(event_read, min(4096, MAX_EVENT_BYTES + 1 - len(payload)))
            if not chunk:
                break
            payload.extend(chunk)
        if len(payload) > MAX_EVENT_BYTES:
            raise ProbeError("probe-event-invalid")
        event = read_event_bytes(bytes(payload))
        if event is not None and event["event"] == "exec-refused":
            outcome_exception = "ProbeExecRefused"
        else:
            outcome_exception = error_class
        sandbox = None
        result_payload = _service_result_payload(
            args=args, context=context, event=event, error_class=outcome_exception,
            runtime_sha=runtime_sha, policy_sha=policy_sha,
            preflight_count=exec_state["preflight_count"], systemd_sandbox=sandbox)
        if error_class not in (None, "Refused"):
            result_payload["mount"]["outcome"] = "harness-error"
        if result_payload["mount"]["outcome"] == "target-mount-succeeded":
            if error_class != "Refused":
                result_payload["mount"]["outcome"] = "harness-error"
        elif result_payload["mount"]["outcome"] == "target-mount-refused":
            if error_class != "Refused":
                result_payload["mount"]["outcome"] = "harness-error"
        elif event is None and error_class is None:
            result_payload["mount"]["outcome"] = "harness-error"
        if exec_state["preflight_count"] != 1:
            result_payload["mount"]["outcome"] = "harness-error"
        if event_state["write_failed"]:
            result_payload["mount"]["outcome"] = "harness-error"
        result_payload["mount"]["daemon_exec_attempted"] = exec_state["exec_attempted"]
        _write_result_to_runtime(pathlib.Path(args.result), result_payload)
        _notify_ready()
        if result_payload["mount"]["outcome"] == "harness-error":
            return 4
        return 3 if result_payload["mount"]["outcome"] == "inconclusive" else 0
    finally:
        os.execve = original_execve
        subprocess.Popen = original_popen
        try:
            os.close(event_read)
        except OSError:
            pass
        try:
            os.close(event_write)
        except OSError:
            pass


def _service_args_parser(parser: argparse.ArgumentParser) -> None:
    for name in ("helper-sha", "run-id", "attempt", "variant", "role", "unit", "result",
                 "source-sha", "workflow-sha", "merge-parent-sha", "runner-environment",
                 "runner-label", "architecture", "kernel-release", "systemd-version"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--owner-uid", required=True, type=int)


def _systemd_service_sandbox(unit: str) -> dict[str, str]:
    return systemd_properties(unit)


def _unit_file_path(unit: str) -> pathlib.Path:
    return SYSTEMD_RUNTIME / unit


def _dropin_paths(unit: str) -> tuple[pathlib.Path, pathlib.Path]:
    directory = SYSTEMD_RUNTIME / f"{unit}.d"
    return directory, directory / "80-workspace-sandbox-diagnostic.conf"


def _workspace_dropin_path(unit: str) -> pathlib.Path:
    return SYSTEMD_RUNTIME / f"{unit}.d" / "20-workspace.conf"


def _remove_exact_result(path: pathlib.Path) -> None:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode) != 0o644
            or info.st_nlink != 1 or info.st_size > 32 * 1024):
        raise ProbeError("cleanup-failed")
    os.unlink(path)


def _diagnostic_socket_snapshot(instance, *, require_absent: bool = False) -> dict[str, int] | None:
    socket_path = pathlib.Path(instance.workspace_socket)
    pid_path = pathlib.Path(str(socket_path) + ".pid")
    if pid_path.exists() or pid_path.is_symlink():
        raise ProbeError("cleanup-failed")
    try:
        info = os.lstat(socket_path)
    except FileNotFoundError:
        return None
    if (not stat.S_ISSOCK(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != instance.owner_uid or info.st_gid != instance.vm_gid
            or stat.S_IMODE(info.st_mode) != 0o660 or info.st_nlink != 1):
        raise ProbeError("cleanup-failed")
    if require_absent:
        raise ProbeError("unit-collision")
    return {"device": info.st_dev, "inode": info.st_ino, "uid": info.st_uid,
            "gid": info.st_gid, "mode": stat.S_IMODE(info.st_mode), "nlink": info.st_nlink}


def _socket_ownership_marker(args, role: str) -> str:
    validate_role(args.variant, role)
    return (f"little-mester-vm-wsdiag/v{OWNERSHIP_SCHEMA_VERSION}/"
            f"{args.run_id}/{args.attempt}/{args.variant}/{role}")


def _socket_ownership_path(args, role: str) -> pathlib.Path:
    validate_role(args.variant, role)
    return stage_root(args.run_id, args.attempt, args.variant) / f"socket-{role}.json"


def _socket_ownership_context(args, instance, role: str, unit: str,
                              unit_bytes: bytes) -> dict[str, Any]:
    expected_unit = unit_name(args.run_id, args.attempt, args.variant, role)
    if unit != expected_unit or not isinstance(unit_bytes, bytes) or not unit_bytes:
        raise ProbeError("invalid-input")
    return {
        "schema_version": OWNERSHIP_SCHEMA_VERSION,
        "marker": _socket_ownership_marker(args, role),
        "run_id": args.run_id, "attempt": args.attempt,
        "variant": args.variant, "role": role, "unit": unit,
        "unit_sha256": _sha256(unit_bytes),
        "socket_path": str(instance.workspace_socket),
        "owner_uid": instance.owner_uid, "socket_gid": instance.vm_gid,
        "socket_mode": 0o660, "pre_start_absent": True,
    }


def _write_socket_ownership(path: pathlib.Path, context: dict[str, Any], *,
                            socket_identity: dict[str, int] | None = None,
                            create: bool) -> None:
    """Durably publish the root-only reservation/identity state for one role."""
    payload = dict(context)
    payload["socket_identity"] = socket_identity
    encoded = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    if len(encoded) > SOCKET_OWNERSHIP_LIMIT:
        raise ProbeError("cleanup-failed")
    try:
        parent = os.lstat(path.parent)
        if (not stat.S_ISDIR(parent.st_mode) or stat.S_ISLNK(parent.st_mode)
                or parent.st_uid != 0 or parent.st_gid != 0
                or stat.S_IMODE(parent.st_mode) != 0o755):
            raise ProbeError("cleanup-failed")
        before = None if create else _lstat_regular(
            path, uid=0, mode=0o600, max_size=SOCKET_OWNERSHIP_LIMIT)
        flags = os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC
        flags |= os.O_CREAT | os.O_EXCL if create else 0
        fd = os.open(path, flags, 0o600)
    except FileExistsError as error:
        raise ProbeError("unit-collision") from error
    except OSError as error:
        raise ProbeError("cleanup-failed") from error
    try:
        opened = os.fstat(fd)
        if (not stat.S_ISREG(opened.st_mode) or opened.st_uid != 0 or opened.st_gid != 0
                or stat.S_IMODE(opened.st_mode) != 0o600 or opened.st_nlink != 1
                or (before is not None
                    and (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino))):
            raise ProbeError("cleanup-failed")
        if not create:
            os.ftruncate(fd, 0)
        view = memoryview(encoded)
        while view:
            count = os.write(fd, view)
            if count <= 0:
                raise ProbeError("cleanup-failed")
            view = view[count:]
        os.fchown(fd, 0, 0)
        os.fchmod(fd, 0o600)
        os.fsync(fd)
    except OSError as error:
        raise ProbeError("cleanup-failed") from error
    finally:
        os.close(fd)
    try:
        directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except OSError as error:
        raise ProbeError("cleanup-failed") from error


def _read_socket_ownership(path: pathlib.Path, context: dict[str, Any]) -> dict[str, Any] | None:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise ProbeError("cleanup-failed") from error
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1 or not 1 <= info.st_size <= SOCKET_OWNERSHIP_LIMIT):
        raise ProbeError("cleanup-failed")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            opened = os.fstat(fd)
            raw = os.read(fd, SOCKET_OWNERSHIP_LIMIT + 1)
        finally:
            os.close(fd)
        current = os.lstat(path)
    except OSError as error:
        raise ProbeError("cleanup-failed") from error
    if ((opened.st_dev, opened.st_ino, opened.st_uid, opened.st_gid, opened.st_mode,
         opened.st_nlink, opened.st_size)
            != (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode,
                info.st_nlink, info.st_size)
            or (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino)
            or len(raw) != info.st_size or len(raw) > SOCKET_OWNERSHIP_LIMIT):
        raise ProbeError("cleanup-failed")
    try:
        value = json.loads(raw.decode("ascii"))
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ProbeError("cleanup-failed") from error
    expected_keys = set(context) | {"socket_identity"}
    if type(value) is not dict or set(value) != expected_keys:
        raise ProbeError("cleanup-failed")
    if any(value.get(key) != expected for key, expected in context.items()):
        raise ProbeError("cleanup-failed")
    identity = value["socket_identity"]
    if identity is not None:
        if (type(identity) is not dict
                or set(identity) != {"device", "inode", "uid", "gid", "mode", "nlink"}
                or any(type(identity.get(key)) is not int or identity[key] < 0
                       for key in identity)):
            raise ProbeError("cleanup-failed")
        if (identity["uid"] != context["owner_uid"]
                or identity["gid"] != context["socket_gid"]
                or identity["mode"] != context["socket_mode"] or identity["nlink"] != 1):
            raise ProbeError("cleanup-failed")
    return value


def cleanup_one(control, instance, *, unit: str, unit_bytes: bytes | None,
                workspace_dropin_bytes: bytes | None, override_bytes: bytes | None,
                result_path: pathlib.Path,
                allow_partial: bool, socket_identity: dict[str, int] | None = None,
                socket_ownership_path: pathlib.Path | None = None,
                socket_ownership_context: dict[str, Any] | None = None) -> dict[str, Any]:
    unit_path = _unit_file_path(unit)
    dropin_dir, dropin_path = _dropin_paths(unit)
    try:
        unit_info = os.lstat(unit_path)
    except FileNotFoundError:
        unit_info = None
    if unit_info is not None:
        if (unit_bytes is None or not stat.S_ISREG(unit_info.st_mode)
                or stat.S_ISLNK(unit_info.st_mode) or unit_info.st_uid != 0
                or unit_info.st_gid != 0 or stat.S_IMODE(unit_info.st_mode) != 0o644
                or unit_info.st_nlink != 1 or unit_path.read_bytes() != unit_bytes):
            raise ProbeError("cleanup-failed")
    try:
        directory_info = os.lstat(dropin_dir)
    except FileNotFoundError:
        directory_info = None
    if directory_info is not None:
        if (not stat.S_ISDIR(directory_info.st_mode) or stat.S_ISLNK(directory_info.st_mode)
                or directory_info.st_uid != 0 or directory_info.st_gid != 0
                or stat.S_IMODE(directory_info.st_mode) != 0o755):
            raise ProbeError("cleanup-failed")
        for path, expected in ((_workspace_dropin_path(unit), workspace_dropin_bytes),
                               (dropin_path, override_bytes)):
            try:
                dropin_info = os.lstat(path)
            except FileNotFoundError:
                dropin_info = None
            if dropin_info is not None:
                if (expected is None or not stat.S_ISREG(dropin_info.st_mode)
                        or stat.S_ISLNK(dropin_info.st_mode) or dropin_info.st_uid != 0
                        or dropin_info.st_gid != 0 or stat.S_IMODE(dropin_info.st_mode) != 0o644
                        or dropin_info.st_nlink != 1 or path.read_bytes() != expected):
                    raise ProbeError("cleanup-failed")

    if (socket_ownership_path is None) != (socket_ownership_context is None):
        raise ProbeError("cleanup-failed")
    ownership_info = None
    ownership = None
    if socket_ownership_path is not None:
        try:
            ownership_info = os.lstat(socket_ownership_path)
        except FileNotFoundError:
            ownership_info = None
        except OSError as error:
            raise ProbeError("cleanup-failed") from error
        ownership = _read_socket_ownership(socket_ownership_path, socket_ownership_context)
        if ownership is not None and (unit_info is None or unit_bytes is None):
            raise ProbeError("cleanup-failed")

    status = _systemctl(["show", "--no-pager", "--property=LoadState", "--property=ActiveState",
                         "--property=SubState", "--property=MainPID",
                         "--property=ControlGroup", unit])
    if status.returncode:
        raise ProbeError("systemd-unavailable")
    values = {}
    for line in status.stdout.splitlines():
        key, sep, value = line.partition("=")
        if sep and key in {"LoadState", "ActiveState", "SubState", "MainPID", "ControlGroup"}:
            if key in values:
                raise ProbeError("cleanup-failed")
            values[key] = value
    expected_cgroup = f"/system.slice/{unit}"
    if values.get("LoadState") == "loaded":
        # A loaded unit without our exact root-owned fragment is not ours to
        # stop, even if the workflow-scoped name happens to match.
        if unit_info is None:
            raise ProbeError("unit-collision")
        if values.get("ControlGroup") not in ("", expected_cgroup):
            raise ProbeError("cleanup-failed")
        if not re.fullmatch(r"[0-9]{1,10}", values.get("MainPID", "")):
            raise ProbeError("cleanup-failed")
        if (values.get("ActiveState") == "active"
                and values.get("ControlGroup") != expected_cgroup
                and not (values.get("SubState") == "exited"
                         and values.get("MainPID") == "0"
                         and values.get("ControlGroup") == "")):
            raise ProbeError("cleanup-failed")
        stopped = _systemctl(["stop", unit], timeout=20, capture=False)
        if stopped.returncode:
            raise ProbeError("cleanup-failed")
        after = _service_unit_status(unit, expected_cgroup=expected_cgroup)
        if after.get("ActiveState") not in ("inactive", "failed") or after.get("MainPID") != "0":
            raise ProbeError("cleanup-failed")
    elif values.get("LoadState") != "not-found":
        raise ProbeError("cleanup-failed")
    if _cgroup_members(expected_cgroup):
        raise ProbeError("cleanup-failed")
    if _unit_jobs(unit):
        raise ProbeError("cleanup-failed")

    socket_path = pathlib.Path(instance.workspace_socket)
    pid_path = pathlib.Path(str(socket_path) + ".pid")
    if pid_path.exists() or pid_path.is_symlink():
        raise ProbeError("cleanup-failed")
    current_socket = _diagnostic_socket_snapshot(instance)
    if current_socket is not None:
        recorded_identity = None if ownership is None else ownership["socket_identity"]
        if (socket_identity is not None and recorded_identity is not None
                and socket_identity != recorded_identity):
            raise ProbeError("cleanup-failed")
        expected_identity = socket_identity or recorded_identity
        if expected_identity is None or current_socket != expected_identity:
            raise ProbeError("cleanup-failed")
        os.unlink(socket_path)
    if socket_path.exists() or socket_path.is_symlink():
        raise ProbeError("cleanup-failed")
    staging_directory = _workspace_staging_directory(instance)
    if staging_directory.exists() or staging_directory.is_symlink():
        raise ProbeError("cleanup-failed")

    # Retire the durable socket reservation after the exact unit has stopped,
    # its cgroup is empty, and the reserved socket is absent, but before
    # removing the unit fragment. An interruption must not leave an ownership
    # record that cannot be consumed because its fragment is already gone.
    if ownership_info is not None:
        current_info = os.lstat(socket_ownership_path)
        if ((current_info.st_dev, current_info.st_ino) !=
                (ownership_info.st_dev, ownership_info.st_ino)
                or _read_socket_ownership(socket_ownership_path, socket_ownership_context)
                != ownership):
            raise ProbeError("cleanup-failed")
        os.unlink(socket_ownership_path)
    if (socket_ownership_path is not None
            and (socket_ownership_path.exists() or socket_ownership_path.is_symlink())):
        raise ProbeError("cleanup-failed")

    _remove_exact_result(result_path)
    if directory_info is not None:
        for path, expected in ((_workspace_dropin_path(unit), workspace_dropin_bytes),
                               (dropin_path, override_bytes)):
            if path.exists():
                if expected is None or path.read_bytes() != expected:
                    raise ProbeError("cleanup-failed")
                os.unlink(path)
        if list(dropin_dir.iterdir()):
            raise ProbeError("cleanup-failed")
        os.rmdir(dropin_dir)
    if unit_info is not None:
        if unit_path.read_bytes() != unit_bytes:
            raise ProbeError("cleanup-failed")
        os.unlink(unit_path)
    if unit_info is not None or directory_info is not None:
        reload = _systemctl(["daemon-reload"], timeout=20, capture=False)
        if reload.returncode:
            raise ProbeError("cleanup-failed")
    final = _systemctl(["show", "--no-pager", "--property=LoadState", unit])
    if (final.returncode or len(final.stdout.splitlines()) != 1
            or final.stdout.splitlines()[0] != "LoadState=not-found"):
        raise ProbeError("cleanup-failed")
    if (unit_path.exists() or unit_path.is_symlink() or dropin_dir.exists()
            or dropin_dir.is_symlink() or result_path.exists() or result_path.is_symlink()):
        raise ProbeError("cleanup-failed")
    return {"verified": True, "main_pid_zero": True, "cgroup_empty": True,
            "files_removed": True, "jobs_absent": True, "workspace_socket_absent": True}


def _loaded_profile(control, *, owner_uid: int, verify_runtime: bool):
    try:
        loaded = control._load_profile(PROFILE_NAME, owner_uid=owner_uid,
                                       verify_runtime=verify_runtime)
    except Exception as error:
        raise ProbeError("profile-mapping-unavailable") from error
    if type(loaded) is not tuple or len(loaded) != 3:
        raise ProbeError("profile-mapping-unavailable")
    _core, mapping, instance = loaded
    if type(mapping) is not dict:
        raise ProbeError("profile-mapping-unavailable")
    if mapping.get("workspace") is None:
        raise ProbeError("profile-workspace-unavailable")
    runtime = mapping.get("runtime")
    if type(runtime) is not dict or SHA_RE.fullmatch(runtime.get("sha", "")) is None:
        raise ProbeError("profile-runtime-unavailable")
    return mapping, instance


def _profile_paths_for_cleanup(control, *, owner_uid: int):
    """Load the identity needed for exact cleanup without execution-only gates."""
    return _loaded_profile(control, owner_uid=owner_uid, verify_runtime=False)


def _profile_paths_and_state(control, *, owner_uid: int, expected_sha: str):
    try:
        mapping, instance = _loaded_profile(
            control, owner_uid=owner_uid, verify_runtime=True)
    except ProbeError as verification_error:
        if verification_error.code != "profile-mapping-unavailable":
            raise
        # A profile can load while its runtime verification fails. Retry only
        # the read-only mapping load to distinguish that case from an absent or
        # malformed mapping; it never grants execution or cleanup authority.
        try:
            mapping, _instance = _loaded_profile(
                control, owner_uid=owner_uid, verify_runtime=False)
        except ProbeError as mapping_error:
            raise mapping_error from verification_error
        if mapping["runtime"]["sha"] != expected_sha:
            raise ProbeError("runtime-sha-mismatch") from verification_error
        raise ProbeError("profile-runtime-unavailable") from verification_error
    if mapping["runtime"]["sha"] != expected_sha:
        raise ProbeError("runtime-sha-mismatch")
    for unit in (instance.vm_unit, instance.proxy_unit, instance.workspace_unit, instance.metrics_unit):
        state = _systemctl(["show", "--no-pager", "--property=ActiveState", "--property=MainPID", unit])
        if state.returncode:
            raise ProbeError("systemd-unavailable")
        values = dict(line.split("=", 1) for line in state.stdout.splitlines() if "=" in line)
        active_state = values.get("ActiveState")
        main_pid = values.get("MainPID")
        if (active_state is None or main_pid is None
                or re.fullmatch(r"[0-9]{1,10}", main_pid) is None):
            raise ProbeError("production-unit-state-unavailable")
        if active_state not in ("inactive", "failed") or main_pid != "0":
            raise ProbeError("production-units-active")
    return mapping, instance


def _validated_profile_owner(owner_uid: Any):
    if type(owner_uid) is not int or not 1 <= owner_uid < 2**32:
        raise ProbeError("invalid-input")
    try:
        owner = pwd.getpwuid(owner_uid)
    except KeyError as error:
        raise ProbeError("profile-owner-unavailable") from error
    if owner.pw_uid != owner_uid:
        raise ProbeError("profile-owner-unavailable")
    return owner


def _verify_workspace_mapping_identity(mapping: dict[str, Any], instance,
                                       owner_uid: int, *,
                                       workspace_view: pathlib.Path | None = None,
                                       require_empty: bool = True) -> pathlib.Path:
    """Validate the mapping identity through the host path or fixed service bind."""
    _validated_profile_owner(owner_uid)
    if type(mapping) is not dict:
        raise ProbeError("profile-mapping-unavailable")
    record = mapping.get("workspace")
    if (type(mapping.get("owner_uid")) is not int or mapping["owner_uid"] != owner_uid
            or type(getattr(instance, "owner_uid", None)) is not int
            or instance.owner_uid != owner_uid):
        raise ProbeError("workspace-owner-mismatch")
    if type(record) is not dict or set(record) != {"path", "device", "inode", "mount_id"}:
        raise ProbeError("workspace-record-invalid")
    path_value = record.get("path")
    if type(path_value) is not str:
        raise ProbeError("workspace-path-invalid")
    if (not path_value or "\0" in path_value or not os.path.isabs(path_value)
            or path_value != os.path.normpath(path_value)):
        raise ProbeError("workspace-path-invalid")
    try:
        recorded_path = pathlib.Path(path_value)
        instance_path = pathlib.Path(instance.workspace_path)
    except (AttributeError, TypeError, ValueError, OSError) as error:
        raise ProbeError("workspace-path-invalid") from error
    if instance_path != recorded_path:
        raise ProbeError("workspace-path-mismatch")
    if (type(record.get("device")) is not int or record["device"] <= 0
            or type(record.get("inode")) is not int or record["inode"] <= 0
            or type(record.get("mount_id")) is not int or record["mount_id"] <= 0):
        raise ProbeError("workspace-record-invalid")
    if (type(getattr(instance, "workspace_device", None)) is not int
            or type(getattr(instance, "workspace_inode", None)) is not int
            or instance.workspace_device != record["device"]
            or instance.workspace_inode != record["inode"]):
        raise ProbeError("workspace-record-mismatch")
    try:
        workspace = recorded_path if workspace_view is None else pathlib.Path(workspace_view)
    except (TypeError, ValueError, OSError) as error:
        raise ProbeError("workspace-path-invalid") from error
    if workspace_view is not None and workspace != pathlib.Path("/workspace"):
        raise ProbeError("workspace-service-view-invalid")
    if not workspace.is_absolute() or str(workspace) != os.path.normpath(str(workspace)):
        raise ProbeError("workspace-path-invalid")
    try:
        info = os.lstat(workspace)
    except (OSError, ValueError) as error:
        raise ProbeError("workspace-directory-unavailable") from error
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise ProbeError("workspace-directory-unsafe")
    if info.st_uid != owner_uid:
        raise ProbeError("workspace-owner-mismatch")
    if stat.S_IMODE(info.st_mode) != 0o700:
        raise ProbeError("workspace-directory-mode-invalid")
    if (info.st_dev, info.st_ino) != (record["device"], record["inode"]):
        raise ProbeError("workspace-filesystem-identity-mismatch")
    if require_empty:
        try:
            with os.scandir(workspace) as entries:
                empty = next(entries, None) is None
        except (OSError, ValueError) as error:
            raise ProbeError("workspace-directory-unavailable") from error
        if not empty:
            raise ProbeError("workspace-directory-not-empty")
    return workspace


def _production_units_stopped(instance) -> bool:
    for unit in (instance.vm_unit, instance.proxy_unit, instance.workspace_unit,
                 instance.metrics_unit):
        state = _systemctl(["show", "--no-pager", "--property=ActiveState",
                            "--property=MainPID", unit])
        if state.returncode:
            return False
        values = dict(line.split("=", 1) for line in state.stdout.splitlines() if "=" in line)
        if values.get("ActiveState") not in ("inactive", "failed") or values.get("MainPID") != "0":
            return False
    return True


def _run_one(control, instance, helper: pathlib.Path, args, context: dict[str, str],
             production_sandbox: dict[str, str], role: str,
             socket_identity_holder: dict[str, Any],
             result_holder: dict[str, Any]) -> dict[str, Any]:
    unit = unit_name(args.run_id, args.attempt, args.variant, role)
    result_path = _result_file_path(instance, unit)
    service_result = _result_in_service_path(unit)
    unit_path = _unit_file_path(unit)
    dropin_dir, dropin_path = _dropin_paths(unit)
    workspace_dropin_path = _workspace_dropin_path(unit)
    unit_bytes = _render_unit(control, instance, helper, args, role, unit, service_result, context)
    workspace_dropin_bytes = control._expected_workspace_dropin(instance)
    override_bytes = render_override(args.variant) if role == "candidate" else None
    if role != "candidate":
        override_bytes = None
    ownership_path = _socket_ownership_path(args, role)
    ownership_context = _socket_ownership_context(args, instance, role, unit, unit_bytes)
    _diagnostic_socket_snapshot(instance, require_absent=True)
    staging_directory = _workspace_staging_directory(instance)
    if staging_directory.exists() or staging_directory.is_symlink():
        raise ProbeError("unit-collision")
    for path in (unit_path, dropin_dir, result_path, workspace_dropin_path):
        if path.exists() or path.is_symlink():
            raise ProbeError("unit-collision")
    loaded = _systemctl(["show", "--property=LoadState", unit])
    if loaded.returncode == 0 and "LoadState=loaded" in loaded.stdout.splitlines():
        raise ProbeError("unit-collision")
    result: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION, "variant_id": args.variant, "role": role,
        "unit": unit, "source_sha": context["source_sha"], "workflow_sha": context["workflow_sha"],
        "merge_parent_sha": context["merge_parent_sha"],
        "runner": {key: context[key] for key in (
            "runner_environment", "runner_label", "ubuntu_id", "ubuntu_version",
            "architecture", "kernel_release", "systemd_version")},
        "runtime": {"selected_sha": context["workflow_sha"]},
        "mount": {"outcome": "harness-error", "stage": None, "operation": None,
                  "errno": None, "errno_name": None, "error": "not-run", "event": None,
                  "original_mount_returned": False, "child_state": None,
                  "bootstrap_exception": None, "daemon_exec_attempted": False,
                  "virtiofsd_version_preflight_count": 0},
        "effective_sandbox": None,
        "unit_differences": list(DOCUMENTED_UNIT_DIFFERENCES),
        "cleanup": {"verified": False},
    }
    result_holder["result"] = result
    socket_identity = None
    diagnostic_started = False
    try:
        _write_root_file(unit_path, unit_bytes, mode=0o644)
        os.mkdir(dropin_dir, 0o755)
        os.chown(dropin_dir, 0, 0)
        os.chmod(dropin_dir, 0o755)
        _write_root_file(workspace_dropin_path, workspace_dropin_bytes, mode=0o644)
        if override_bytes is not None:
            _write_root_file(dropin_path, override_bytes, mode=0o644)
        reload = _systemctl(["daemon-reload"], timeout=20, capture=False)
        if reload.returncode:
            raise ProbeError("systemd-unavailable")
        actual = systemd_properties(unit)
        comparison = compare_sandbox(production_sandbox, actual, args.variant, role)
        provenance = compare_unit_provenance(instance, unit, override_bytes=override_bytes)
        comparison["provenance"] = provenance
        comparison["matches"] = comparison["matches"] and provenance["matches"]
        result["effective_sandbox"] = comparison
        if not comparison["matches"]:
            raise ProbeError("sandbox-mismatch")
        # Reserve the previously absent exact socket slot before systemd can
        # publish it. Independent cleanup can consume this protected record
        # after proving this exact unit is stopped and its cgroup empty.
        _write_socket_ownership(ownership_path, ownership_context, create=True)
        diagnostic_started = True
        start = _systemctl(["start", unit], timeout=65, capture=False)
        socket_identity = _diagnostic_socket_snapshot(instance)
        socket_identity_holder["identity"] = socket_identity
        if socket_identity is not None:
            _write_socket_ownership(ownership_path, ownership_context,
                                    socket_identity=socket_identity, create=False)
        try:
            raw = _read_limited(result_path, 32 * 1024)
        except ProbeError as error:
            if error.code == "unsafe-helper":
                raise ProbeError("probe-result-missing") from error
            raise
        try:
            service_result_payload = json.loads(raw.decode("ascii"))
        except (UnicodeError, json.JSONDecodeError) as error:
            raise ProbeError("probe-result-invalid") from error
        validate_service_result(service_result_payload, args=args, role=role,
                                context=context, unit=unit)
        for key, value in service_result_payload.items():
            if key not in ("effective_sandbox", "unit_differences", "cleanup"):
                result[key] = value
        result["cleanup"] = cleanup_one(
            control, instance, unit=unit, unit_bytes=unit_bytes,
            workspace_dropin_bytes=workspace_dropin_bytes, override_bytes=override_bytes,
            result_path=result_path, allow_partial=True, socket_identity=socket_identity,
            socket_ownership_path=ownership_path,
            socket_ownership_context=ownership_context)
        socket_identity_holder["cleanup_verified"] = result["cleanup"].get("verified") is True
        if result["mount"]["outcome"] == "harness-error":
            raise ProbeError("probe-exec-attempted" if result["mount"]["daemon_exec_attempted"]
                             else "probe-result-invalid")
        if start.returncode and result["mount"]["outcome"] not in ("inconclusive",):
            raise ProbeError("unit-start-failed")
    except BaseException:
        if diagnostic_started and socket_identity is None:
            try:
                socket_identity = _diagnostic_socket_snapshot(instance)
                socket_identity_holder["identity"] = socket_identity
            except BaseException:
                pass
        if not result["cleanup"].get("verified"):
            try:
                result["cleanup"] = cleanup_one(
                    control, instance, unit=unit, unit_bytes=unit_bytes,
                    workspace_dropin_bytes=workspace_dropin_bytes,
                    override_bytes=override_bytes, result_path=result_path, allow_partial=True,
                    socket_identity=socket_identity, socket_ownership_path=ownership_path,
                    socket_ownership_context=ownership_context)
                socket_identity_holder["cleanup_verified"] = (
                    result["cleanup"].get("verified") is True)
            except BaseException:
                result["cleanup"] = {"verified": False}
                socket_identity_holder["cleanup_verified"] = False
        raise
    return result


def validate_service_result(value: Any, *, args, role: str,
                            context: dict[str, str], unit: str) -> dict[str, Any]:
    required = {
        "schema_version", "variant_id", "role", "unit", "source_sha", "workflow_sha",
        "merge_parent_sha", "runner", "runtime", "mount", "effective_sandbox",
        "unit_differences", "cleanup",
    }
    if type(value) is not dict or set(value) != required:
        raise ProbeError("probe-result-invalid")
    if (value.get("schema_version") != SCHEMA_VERSION or value.get("variant_id") != args.variant
            or value.get("role") != role or value.get("unit") != unit
            or value.get("source_sha") != context["source_sha"]
            or value.get("workflow_sha") != context["workflow_sha"]
            or value.get("merge_parent_sha") != context["merge_parent_sha"]):
        raise ProbeError("probe-result-invalid")
    mount = value.get("mount")
    if type(mount) is not dict or set(mount) != {
            "outcome", "stage", "operation", "errno", "errno_name", "error", "event",
            "reason", "original_mount_returned", "child_state", "child_state_timing",
            "bootstrap_exception",
            "daemon_exec_attempted", "virtiofsd_version_preflight_count"}:
        raise ProbeError("probe-result-invalid")
    if mount["outcome"] not in ("target-mount-succeeded", "target-mount-refused", "inconclusive", "harness-error"):
        raise ProbeError("probe-result-invalid")
    if mount["stage"] is not None and mount["stage"] not in BOOTSTRAP_STAGE_OPERATION | {"daemon-exec": "execve"}:
        raise ProbeError("probe-result-invalid")
    if mount["operation"] is not None:
        wanted = BOOTSTRAP_STAGE_OPERATION.get(mount["stage"], "execve" if mount["stage"] == "daemon-exec" else None)
        if mount["operation"] != wanted:
            raise ProbeError("probe-result-invalid")
    if mount["event"] is not None and mount["event"] not in (
            "syscall-refused", "exec-refused", "target-mount-succeeded", "harness-refused"):
        raise ProbeError("probe-result-invalid")
    if not isinstance(mount["error"], str) or len(mount["error"]) > 256:
        raise ProbeError("probe-result-invalid")
    if type(mount["daemon_exec_attempted"]) is not bool or type(mount["original_mount_returned"]) is not bool:
        raise ProbeError("probe-result-invalid")
    if mount["virtiofsd_version_preflight_count"] != 1:
        raise ProbeError("probe-result-invalid")
    if mount["errno"] is None:
        if mount["errno_name"] is not None:
            raise ProbeError("probe-result-invalid")
    elif (type(mount["errno"]) is not int or not 1 <= mount["errno"] <= 4095
          or mount["errno_name"] != errno.errorcode.get(mount["errno"], "UNKNOWN")):
        raise ProbeError("probe-result-invalid")
    if mount["errno"] is not None:
        wanted_error = (f"stage={mount['stage']} syscall={mount['operation']} "
                        f"errno={mount['errno']} ({mount['errno_name']})")
        if mount["error"] != wanted_error:
            raise ProbeError("probe-result-invalid")
    if mount["child_state"] is not None and not _safe_child_state(mount["child_state"]):
        raise ProbeError("probe-result-invalid")
    if mount["event"] is None:
        if any(mount[key] is not None for key in (
                "stage", "operation", "errno", "errno_name", "reason", "child_state",
                "child_state_timing")) or mount["outcome"] != "harness-error":
            raise ProbeError("probe-result-invalid")
    else:
        try:
            validate_probe_event({
                "schema_version": SCHEMA_VERSION, "event": mount["event"],
                "stage": mount["stage"], "operation": mount["operation"],
                "errno": mount["errno"], "errno_name": mount["errno_name"],
                "reason": mount["reason"],
                "original_mount_returned": mount["original_mount_returned"],
                "child_state": mount["child_state"],
                "child_state_timing": mount["child_state_timing"],
            })
        except ProbeError as error:
            raise ProbeError("probe-result-invalid") from error
        expected_outcome = {
            "target-mount-succeeded": "target-mount-succeeded",
            "harness-refused": "harness-error",
            "exec-refused": "harness-error",
            "syscall-refused": ("target-mount-refused" if mount["stage"] == TARGET_STAGE
                                 else "inconclusive"),
        }.get(mount["event"])
        if expected_outcome is None or mount["outcome"] != expected_outcome:
            raise ProbeError("probe-result-invalid")
    if mount["daemon_exec_attempted"] is not (mount["event"] == "exec-refused"):
        raise ProbeError("probe-result-invalid")
    if (mount["bootstrap_exception"] is not None
            and (not isinstance(mount["bootstrap_exception"], str)
                 or re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}",
                                 mount["bootstrap_exception"]) is None)):
        raise ProbeError("probe-result-invalid")
    if (not isinstance(value["runtime"], dict)
            or set(value["runtime"]) != {"selected_sha", "workspace_policy_sha256"}
            or value["runtime"].get("selected_sha") != context["workflow_sha"]
            or SHA256_RE.fullmatch(value["runtime"].get("workspace_policy_sha256", "")) is None):
        raise ProbeError("probe-result-invalid")
    if not isinstance(value["runner"], dict) or any(
            value["runner"].get(key) != context[key]
            for key in ("runner_environment", "runner_label", "ubuntu_id", "ubuntu_version",
                        "architecture", "kernel_release", "systemd_version")):
        raise ProbeError("probe-result-invalid")
    if (value["effective_sandbox"] is not None
            or value["unit_differences"] != DOCUMENTED_UNIT_DIFFERENCES
            or value["cleanup"] != {"verified": False}):
        raise ProbeError("probe-result-invalid")
    return value


def _artifact_path(args) -> pathlib.Path:
    variant = validate_variant(args.variant)
    run_id = str(args.run_id)
    attempt = str(args.attempt)
    if re.fullmatch(r"[1-9][0-9]{0,19}", run_id) is None or re.fullmatch(r"[1-9][0-9]{0,5}", attempt) is None:
        raise ProbeError("invalid-input")
    runner_temp = pathlib.Path(args.runner_temp)
    if (not runner_temp.is_absolute() or str(runner_temp) != os.path.normpath(str(runner_temp))
            or ".." in runner_temp.parts):
        raise ProbeError("invalid-input")
    return runner_temp / f"little-mester-workspace-sandbox-{variant}-{run_id}-{attempt}.json"


def _experiment_run(args) -> int:
    validate_variant(args.variant)
    _validated_profile_owner(args.owner_uid)
    helper = verify_self(args.helper_sha, args.run_id, args.attempt, args.variant)
    if os.geteuid() != 0 or os.getuid() != 0:
        raise ProbeError("unsafe-helper")
    context = _capture_runner_metadata(args)
    control = load_control()
    _mapping, instance = _profile_paths_and_state(
        control, owner_uid=args.owner_uid, expected_sha=context["workflow_sha"])
    workspace = _verify_workspace_mapping_identity(_mapping, instance, args.owner_uid)
    production_files = _snapshot_production_files(control, instance)
    production_sandbox = systemd_properties(instance.workspace_unit)
    roles = RUN_ROLES[args.variant]
    results = []
    errors: list[str] = []
    cleanup_verified = True
    production_units_stopped = True
    production_sandbox_unchanged = True
    socket_identities = {role: {"identity": None, "cleanup_verified": False}
                         for role in roles}
    result_holders = {role: {} for role in roles}
    try:
        for role in roles:
            try:
                result = _run_one(control, instance, helper, args, context,
                                  production_sandbox, role, socket_identities[role],
                                  result_holders[role])
                results.append(result)
                cleanup_verified &= result.get("cleanup", {}).get("verified") is True
            except ProbeError as error:
                errors.append(error.code)
                partial = result_holders[role].get("result")
                if isinstance(partial, dict):
                    results.append(partial)
                if (role == "candidate"
                        and socket_identities[role].get("cleanup_verified") is True
                        and _verify_production_files(control, instance, production_files)):
                    continue
                break
            except BaseException as error:
                errors.append(f"unexpected-{type(error).__name__}")
                partial = result_holders[role].get("result")
                if isinstance(partial, dict):
                    results.append(partial)
                if (role == "candidate"
                        and socket_identities[role].get("cleanup_verified") is True
                        and _verify_production_files(control, instance, production_files)):
                    continue
                break
        unchanged = _verify_production_files(control, instance, production_files)
        if not unchanged:
            errors.append("production-files-changed")
    finally:
        # Each role's own finally stops its exact unit. This pass covers an
        # interrupted/partial last role without touching profile/default units.
        for role in roles:
            unit = unit_name(args.run_id, args.attempt, args.variant, role)
            try:
                # Derive exact renderer bytes even if creation never completed.
                result_service = _result_in_service_path(unit)
                expected_unit = _render_unit(control, instance, helper, args, role, unit,
                                             result_service, context)
                override = render_override(args.variant) if role == "candidate" else None
                ownership_context = _socket_ownership_context(
                    args, instance, role, unit, expected_unit)
                cleanup_one(control, instance, unit=unit, unit_bytes=expected_unit,
                            workspace_dropin_bytes=control._expected_workspace_dropin(instance),
                            override_bytes=override, result_path=_result_file_path(instance, unit),
                            allow_partial=True,
                            socket_identity=socket_identities[role]["identity"],
                            socket_ownership_path=_socket_ownership_path(args, role),
                            socket_ownership_context=ownership_context)
            except BaseException:
                cleanup_verified = False
                if "cleanup-failed" not in errors:
                    errors.append("cleanup-failed")
        if not _verify_production_files(control, instance, production_files):
            cleanup_verified = False
            if "production-files-changed" not in errors:
                errors.append("production-files-changed")
        try:
            production_units_stopped = _production_units_stopped(instance)
        except BaseException:
            production_units_stopped = False
        if not production_units_stopped:
            if "production-unit-state-changed" not in errors:
                errors.append("production-unit-state-changed")
        try:
            production_sandbox_unchanged = (
                systemd_properties(instance.workspace_unit) == production_sandbox)
        except BaseException:
            production_sandbox_unchanged = False
        if not production_sandbox_unchanged:
            if "production-sandbox-changed" not in errors:
                errors.append("production-sandbox-changed")

    payload = {
        "schema_version": SCHEMA_VERSION, "experiment": "workspace-sandbox-matrix",
        "variant_id": args.variant, "runner": {key: context[key] for key in (
            "runner_environment", "runner_label", "ubuntu_id", "ubuntu_version",
            "architecture", "kernel_release", "systemd_version")},
        "source_sha": context["source_sha"], "workflow_sha": context["workflow_sha"],
        "merge_parent_sha": context["merge_parent_sha"], "runtime_sha": context["workflow_sha"],
        "runs": results, "harness_errors": list(dict.fromkeys(errors)),
        "interpretation": (
            "inconclusive" if errors or len(results) != len(roles)
            or any((run.get("effective_sandbox") or {}).get("matches") is not True
                   for run in results)
            else "diagnostic-only-no-causal-claim"),
        "production_files_unchanged": _verify_production_files(control, instance, production_files),
        "production_units_stopped": production_units_stopped,
        "production_sandbox_unchanged": production_sandbox_unchanged,
        "cleanup_verified": cleanup_verified,
        "final_cleanup_boundary": "ephemeral GitHub-hosted runner destruction",
    }
    artifact = _artifact_path(args)
    owner = pwd.getpwuid(args.owner_uid)
    try:
        _write_artifact(artifact, payload, owner_uid=owner.pw_uid, owner_gid=owner.pw_gid)
    except ProbeError:
        raise
    return 1 if errors or not cleanup_verified else 0


def _write_harness_failure_artifact(args, code: str) -> None:
    try:
        if type(args.owner_uid) is not int or not 1 <= args.owner_uid < 2**32:
            return
        path = _artifact_path(args)
        if path.exists() or path.is_symlink():
            return
        owner = pwd.getpwuid(args.owner_uid)
        failure_code = (code if isinstance(code, str)
                        and (code in HARNESS_ERROR_CODES
                             or re.fullmatch(r"unexpected-[A-Za-z][A-Za-z0-9_]{0,63}", code))
                        else "harness-failed")
        source_sha = args.source_sha if SHA_RE.fullmatch(args.source_sha or "") else "unavailable"
        workflow_sha = (args.workflow_sha if SHA_RE.fullmatch(args.workflow_sha or "")
                        else "unavailable")
        merge_parent_sha = args.merge_parent_sha or "not-applicable"
        if (merge_parent_sha != "not-applicable"
                and SHA_RE.fullmatch(merge_parent_sha) is None):
            merge_parent_sha = "unavailable"
        context = _best_effort_runner_metadata(args)
        payload = {
            "schema_version": SCHEMA_VERSION, "experiment": "workspace-sandbox-matrix",
            "variant_id": args.variant, "runner": context,
            "source_sha": source_sha,
            "workflow_sha": workflow_sha,
            "merge_parent_sha": merge_parent_sha,
            "runtime_sha": "unavailable",
            "runs": [], "harness_errors": [failure_code], "interpretation": "inconclusive",
            "production_files_unchanged": None,
            "production_units_stopped": None, "production_sandbox_unchanged": None,
            "cleanup_verified": False,
            "final_cleanup_boundary": "ephemeral GitHub-hosted runner destruction",
        }
        _write_artifact(path, payload, owner_uid=owner.pw_uid, owner_gid=owner.pw_gid)
    except BaseException:
        return


def _cleanup_role_order(control, instance, helper: pathlib.Path, args,
                        context: dict[str, str]) -> list[str]:
    """Prefer the role whose durable reservation identifies the current socket."""
    roles = list(RUN_ROLES[args.variant])
    try:
        current_socket = _diagnostic_socket_snapshot(instance)
    except ProbeError:
        # Let cleanup_one stop every exact unit before it refuses unsafe socket
        # evidence; an ordering hint must never block process cleanup.
        return roles
    if current_socket is None:
        return roles
    owners = []
    for role in roles:
        try:
            unit = unit_name(args.run_id, args.attempt, args.variant, role)
            expected = _render_unit(
                control, instance, helper, args, role, unit,
                _result_in_service_path(unit), context)
            ownership_context = _socket_ownership_context(args, instance, role, unit, expected)
            ownership = _read_socket_ownership(
                _socket_ownership_path(args, role), ownership_context)
        except Exception:
            # A missing, malformed, or mismatched reservation is not authority
            # to unlink anything. The regular cleanup pass will still stop the
            # unit and fail closed on the socket.
            continue
        if (ownership is not None and ownership["socket_identity"] == current_socket):
            owners.append(role)
    if len(owners) != 1:
        return roles
    owner = owners[0]
    return [owner, *(role for role in roles if role != owner)]


def experiment_main(args) -> int:
    try:
        return _experiment_run(args)
    except ProbeError as error:
        _write_harness_failure_artifact(args, error.code)
        return 1
    except BaseException as error:
        _write_harness_failure_artifact(args, f"unexpected-{type(error).__name__}")
        return 1


def cleanup_main(args) -> int:
    validate_variant(args.variant)
    _validated_profile_owner(args.owner_uid)
    helper = verify_self(args.helper_sha, args.run_id, args.attempt, args.variant)
    if os.geteuid() != 0 or os.getuid() != 0:
        raise ProbeError("unsafe-helper")
    control = load_control()
    mapping, instance = _profile_paths_for_cleanup(control, owner_uid=args.owner_uid)
    _verify_workspace_mapping_identity(
        mapping, instance, args.owner_uid, require_empty=False)
    context = _capture_runner_metadata(args)
    errors = []
    for role in _cleanup_role_order(control, instance, helper, args, context):
        unit = unit_name(args.run_id, args.attempt, args.variant, role)
        try:
            result_service = _result_in_service_path(unit)
            expected = _render_unit(control, instance, helper, args, role, unit,
                                    result_service, context)
            override = render_override(args.variant) if role == "candidate" else None
            ownership_context = _socket_ownership_context(args, instance, role, unit, expected)
            cleanup_one(control, instance, unit=unit, unit_bytes=expected,
                        workspace_dropin_bytes=control._expected_workspace_dropin(instance),
                        override_bytes=override, result_path=_result_file_path(instance, unit),
                        allow_partial=True, socket_ownership_path=_socket_ownership_path(args, role),
                        socket_ownership_context=ownership_context)
        except BaseException:
            errors.append("cleanup-failed")
    if errors:
        return 1
    helper_path = pathlib.Path(__file__).resolve()
    info = _lstat_regular(helper_path, uid=0, mode=0o555, max_size=256 * 1024)
    if _sha256(helper_path.read_bytes()) != args.helper_sha or info.st_nlink != 1:
        raise ProbeError("unsafe-helper")
    os.unlink(helper_path)
    os.rmdir(stage_root(args.run_id, args.attempt, args.variant))
    try:
        root_info = os.lstat(RUNTIME_ROOT)
    except FileNotFoundError:
        return 0
    if (not stat.S_ISDIR(root_info.st_mode) or stat.S_ISLNK(root_info.st_mode)
            or root_info.st_uid != 0 or root_info.st_gid != 0
            or stat.S_IMODE(root_info.st_mode) != 0o755 or os.listdir(RUNTIME_ROOT)):
        raise ProbeError("cleanup-failed")
    os.rmdir(RUNTIME_ROOT)
    return 0


def _validate_summary_payload(value: Any) -> dict[str, Any]:
    required = {
        "schema_version", "experiment", "variant_id", "runner", "source_sha",
            "workflow_sha", "merge_parent_sha", "runtime_sha", "runs", "harness_errors",
        "interpretation",
        "production_files_unchanged", "production_units_stopped",
        "production_sandbox_unchanged", "cleanup_verified", "final_cleanup_boundary",
    }
    if type(value) is not dict or set(value) != required:
        raise ProbeError("probe-result-invalid")
    variant = value.get("variant_id")
    if (value.get("schema_version") != SCHEMA_VERSION
            or value.get("experiment") != "workspace-sandbox-matrix"
            or not isinstance(variant, str) or variant not in VARIANT_OVERRIDES):
        raise ProbeError("probe-result-invalid")
    for key in ("source_sha", "workflow_sha", "runtime_sha"):
        if (not isinstance(value[key], str)
                or (value[key] != "unavailable" and SHA_RE.fullmatch(value[key]) is None)):
            raise ProbeError("probe-result-invalid")
    if (value["merge_parent_sha"] != "not-applicable"
            and value["merge_parent_sha"] != "unavailable"
            and (not isinstance(value["merge_parent_sha"], str)
                 or SHA_RE.fullmatch(value["merge_parent_sha"]) is None)):
        raise ProbeError("probe-result-invalid")
    runner = value.get("runner")
    if type(runner) is not dict or set(runner) != {
            "runner_environment", "runner_label", "ubuntu_id", "ubuntu_version",
            "architecture", "kernel_release", "systemd_version"}:
        raise ProbeError("probe-result-invalid")
    if (runner["runner_environment"] not in ("github-hosted", "unavailable")
            or runner["runner_label"] not in ("ubuntu-24.04", "unavailable")
            or runner["ubuntu_id"] not in ("ubuntu", "unavailable")
            or runner["ubuntu_version"] not in ("24.04", "unavailable")):
        raise ProbeError("probe-result-invalid")
    for key in ("architecture", "kernel_release", "systemd_version"):
        if not isinstance(runner[key], str) or SAFE_VERSION_RE.fullmatch(runner[key]) is None:
            raise ProbeError("probe-result-invalid")
    runs = value.get("runs")
    if type(runs) is not list or len(runs) > len(RUN_ROLES[variant]):
        raise ProbeError("probe-result-invalid")
    observed_roles = []
    for run in runs:
        if type(run) is not dict or run.get("variant_id") != variant:
            raise ProbeError("probe-result-invalid")
        role = run.get("role")
        if role not in RUN_ROLES[variant]:
            raise ProbeError("probe-result-invalid")
        observed_roles.append(role)
        mount = run.get("mount")
        if type(mount) is not dict or mount.get("outcome") not in (
                "target-mount-succeeded", "target-mount-refused", "inconclusive", "harness-error"):
            raise ProbeError("probe-result-invalid")
        if mount.get("stage") is not None:
            stage = mount["stage"]
            if (not isinstance(stage, str)
                    or (stage not in BOOTSTRAP_STAGE_OPERATION and stage != "daemon-exec")):
                raise ProbeError("probe-result-invalid")
        if (mount.get("operation") is not None
                and mount["operation"] != BOOTSTRAP_STAGE_OPERATION.get(
                    mount.get("stage"), "execve" if mount.get("stage") == "daemon-exec" else None)):
            raise ProbeError("probe-result-invalid")
        errno_name = mount.get("errno_name")
        if errno_name is not None and (not isinstance(errno_name, str)
                                       or ERRNO_NAME_RE.fullmatch(errno_name) is None):
            raise ProbeError("probe-result-invalid")
        sandbox = run.get("effective_sandbox")
        cleanup = run.get("cleanup")
        if ((sandbox is not None
             and (type(sandbox) is not dict or type(sandbox.get("matches")) is not bool))
                or type(cleanup) is not dict or type(cleanup.get("verified")) is not bool):
            raise ProbeError("probe-result-invalid")
    if observed_roles != list(RUN_ROLES[variant][:len(runs)]):
        raise ProbeError("probe-result-invalid")
    errors = value.get("harness_errors")
    if (type(errors) is not list or len(errors) > 16
            or any(not isinstance(error, str)
                   or (error not in HARNESS_ERROR_CODES
                       and re.fullmatch(r"unexpected-[A-Za-z][A-Za-z0-9_]{0,63}", error)
                       is None)
                   for error in errors)):
        raise ProbeError("probe-result-invalid")
    if (value["production_files_unchanged"] is not None
            and type(value["production_files_unchanged"]) is not bool):
        raise ProbeError("probe-result-invalid")
    if (value["production_units_stopped"] is not None
            and type(value["production_units_stopped"]) is not bool):
        raise ProbeError("probe-result-invalid")
    if (value["production_sandbox_unchanged"] is not None
            and type(value["production_sandbox_unchanged"]) is not bool):
        raise ProbeError("probe-result-invalid")
    if (type(value["cleanup_verified"]) is not bool
            or value["final_cleanup_boundary"] != "ephemeral GitHub-hosted runner destruction"):
        raise ProbeError("probe-result-invalid")
    if value["interpretation"] not in ("inconclusive", "diagnostic-only-no-causal-claim"):
        raise ProbeError("probe-result-invalid")
    comparable = (len(runs) == len(RUN_ROLES[variant]) and not errors
                  and all((run.get("effective_sandbox") or {}).get("matches") is True
                          for run in runs))
    expected_interpretation = (
        "diagnostic-only-no-causal-claim" if comparable else "inconclusive")
    if value["interpretation"] != expected_interpretation:
        raise ProbeError("probe-result-invalid")
    return value


def summary_main(args) -> int:
    path = pathlib.Path(args.summary_file)
    try:
        raw = _read_bounded_artifact(
            path, owner_uid=os.getuid(), owner_gid=os.getgid())
        value = json.loads(raw.decode("ascii"))
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ProbeError("probe-result-missing") from error
    value = _validate_summary_payload(value)
    def display_verification(result):
        return "unverified" if result is None else str(result).lower()

    print("Workspace sandbox diagnostic (Ubuntu 24.04; diagnostic only, not a fix/qualification)")
    print(f"variant={value['variant_id']} source={value['source_sha']} workflow={value['workflow_sha']}")
    for run in value["runs"]:
        mount = run.get("mount", {})
        print("role={role} outcome={outcome} stage={mount_stage} operation={operation} errno={errno_name} "
              "sandbox_match={sandbox} cleanup={cleanup}".format(
                  role=run.get("role", "invalid"), outcome=mount.get("outcome", "invalid"),
                  mount_stage=mount.get("stage") or "none", operation=mount.get("operation") or "none",
                  errno_name=mount.get("errno_name") or "none",
                  sandbox=(run.get("effective_sandbox") or {}).get("matches", False),
                  cleanup=run.get("cleanup", {}).get("verified", False)))
    print(f"production_files_unchanged={display_verification(value['production_files_unchanged'])} "
          f"production_units_stopped={display_verification(value['production_units_stopped'])} "
          f"production_sandbox_unchanged={display_verification(value['production_sandbox_unchanged'])} "
          f"cleanup_verified={display_verification(value['cleanup_verified'])} "
          f"errors={','.join(value['harness_errors']) or 'none'}")
    print(f"interpretation={value['interpretation']}; compare only when every effective sandbox and unit provenance matches.")
    if (value["interpretation"] == "inconclusive" or value["harness_errors"]
            or value["production_files_unchanged"] is not True
            or value["cleanup_verified"] is not True
            or value["production_units_stopped"] is not True
            or value["production_sandbox_unchanged"] is not True):
        return 1
    return 0


def _make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--experiment", action="store_true")
    modes.add_argument("--service", action="store_true")
    modes.add_argument("--cleanup", action="store_true")
    modes.add_argument("--summary", metavar="FILE")
    for name in ("helper-sha", "run-id", "attempt", "variant"):
        parser.add_argument("--" + name, required=False)
    parser.add_argument("--runner-environment", required=False, default="")
    parser.add_argument("--runner-label", required=False, default="")
    parser.add_argument("--source-sha", required=False, default="")
    parser.add_argument("--workflow-sha", required=False, default="")
    parser.add_argument("--merge-parent-sha", required=False, default="not-applicable")
    parser.add_argument("--runner-temp", required=False, default="")
    parser.add_argument("--owner-uid", required=False, type=int, default=0)
    parser.add_argument("--role", required=False)
    parser.add_argument("--unit", required=False)
    parser.add_argument("--result", required=False)
    parser.add_argument("--architecture", required=False, default="")
    parser.add_argument("--kernel-release", required=False, default="")
    parser.add_argument("--systemd-version", required=False, default="")
    return parser


def main() -> int:
    parser = _make_parser()
    args = parser.parse_args()
    try:
        if args.summary is not None:
            args.summary_file = args.summary
            return summary_main(args)
        if (args.helper_sha is None or args.run_id is None or args.attempt is None
                or args.variant is None):
            raise ProbeError("invalid-input")
        validate_variant(args.variant)
        if args.role is None or args.unit is None:
            if args.service:
                raise ProbeError("invalid-input")
            if args.experiment:
                return experiment_main(args)
            if args.cleanup:
                return cleanup_main(args)
            raise ProbeError("invalid-input")
        context = _validate_context_args(args)
        expected_unit = unit_name(args.run_id, args.attempt, args.variant, args.role)
        if args.unit != expected_unit:
            raise ProbeError("invalid-input")
        return service_main(args)
    except ProbeError as error:
        print(f"workspace_sandbox_probe=FAIL code={error.code}", file=sys.stderr, flush=True)
        return 2
    except BaseException as error:  # fixed class only; never print paths or exception text
        print(f"workspace_sandbox_probe=FAIL class={type(error).__name__}", file=sys.stderr, flush=True)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

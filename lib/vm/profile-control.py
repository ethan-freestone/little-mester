#!/usr/bin/python3 -I
"""Small signed host control plane for named persistent VM profiles.

The fixed helper owns profile metadata and lifecycle effects. Profile QEMU is
started through the shared system VM launcher after the protected v2 mapping
and each backing descriptor have been revalidated.
"""

from __future__ import annotations

import ast
import base64
import contextlib
import ctypes
import dataclasses
import errno
import fcntl
import gzip
import grp
import hashlib
import importlib.abc
import importlib.util
import inspect
import io
import json
import os
import pathlib
import pwd
import re
import secrets
import shlex
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import syslog
import tarfile
import tempfile
import time
import uuid
from types import SimpleNamespace
from typing import Any, NamedTuple, TypedDict

# The installed reporting module is loaded by fixed path at runtime. This
# annotation alias marks only parameters carrying its Stage enum values; the
# repository stage-contract check validates every concrete enum member.
Stage = Any

FIXED_LIB = pathlib.Path("/usr/lib/little-mester-vm")
FIXED_HELPER = pathlib.Path("/usr/libexec/little-mester-vm/profile-control")
CONTROL_MANIFEST = pathlib.Path("/usr/libexec/little-mester-vm/control-manifest.json")
CONTROL_JOURNAL_ROOT = pathlib.Path("/var/lib/little-mester-vm-control-transactions")
PROFILE_UNIT_DIRECTORY = pathlib.Path("/etc/systemd/system")
CONFIG = pathlib.Path("/etc/little-mester-vm")
MAPPING_ROOT = CONFIG / "profiles"
STATE_ROOT = pathlib.Path("/var/lib/little-mester-vm/profiles")
RUNTIME_ROOT = pathlib.Path("/run/little-mester-vm-profiles")
CONTROL_LOCK_ROOT = pathlib.Path("/run/little-mester-vm-control")
HOST_ADMISSION_LOCK = CONTROL_LOCK_ROOT / "host-admission.lock"
SHA_LOCK_PREFIX = "sha-"
CODE_LOCK = CONFIG / "code-update.lock"
CODE_MARKER = CONFIG / "code-update.in-progress"
OWNER_RECORD = CONFIG / "profile-control-owner.json"
PROFILE_CONTROL_CORE = pathlib.Path("/usr/libexec/little-mester-vm/profile-control-core.py")
PROFILE_INSTANCE_POLICY = pathlib.Path("/usr/libexec/little-mester-vm/vm-instance.py")
PROFILE_WORKSPACE_ADAPTER = FIXED_LIB / "profile-workspace.py"
PROFILE_CONTROL_SUDOERS = pathlib.Path(
    "/etc/sudoers.d/little-mester-vm-profile-control")
PROFILE_USER_RUNTIME_ROOT = pathlib.Path("/run/user")
PROFILE_CONTROL_TMPFILES = pathlib.Path(
    "/usr/lib/tmpfiles.d/little-mester-vm-control.conf")
PROFILE_CONTROL_GUARDS = {
    "little-mester-vm.service": pathlib.Path(
        "/etc/systemd/system/little-mester-vm.service.d/95-profile-exclusion.conf"),
    "little-mester-vm-proxy.service": pathlib.Path(
        "/etc/systemd/system/little-mester-vm-proxy.service.d/95-profile-exclusion.conf"),
    "little-mester-vm-workspace.service": pathlib.Path(
        "/etc/systemd/system/little-mester-vm-workspace.service.d/95-profile-exclusion.conf"),
    "little-mester-vm-metrics.service": pathlib.Path(
        "/etc/systemd/system/little-mester-vm-metrics.service.d/95-profile-exclusion.conf"),
}
def _control_asset_inventory() -> dict[pathlib.Path, int]:
    """Return the exact fixed shared-control assets authenticated at runtime."""
    return {
        FIXED_LIB / "browser-auth-session.py": 0o644,
        FIXED_LIB / "callback-listener.py": 0o644,
        FIXED_LIB / "mcp-profile-settings.py": 0o644,
        FIXED_LIB / "runtime-root.py": 0o644,
        FIXED_LIB / "vm-stage-reporting.py": 0o644,
        FIXED_LIB / "vm-code-lock.py": 0o644,
        PROFILE_CONTROL_CORE: 0o644,
        PROFILE_INSTANCE_POLICY: 0o644,
        FIXED_HELPER: 0o755,
        PROFILE_WORKSPACE_ADAPTER: 0o644,
        FIXED_LIB / "profile-virtiofs-root.json": 0o644,
        PROFILE_CONTROL_SUDOERS: 0o440,
        OWNER_RECORD: 0o600,
        PROFILE_CONTROL_TMPFILES: 0o644,
        **{path: 0o644 for path in PROFILE_CONTROL_GUARDS.values()},
    }


CONTROL_ASSETS = _control_asset_inventory()
MAX_REQUEST = 12 * 1024
MAX_GUEST_COMMAND_ARGUMENTS = 64
MAX_GUEST_COMMAND_BYTES = 4 * 1024
MAX_GUEST_COMMAND_TIMEOUT = 3600
MAX_RUNTIME_ARCHIVE_BYTES = 32 * 1024 * 1024
MAX_RUNTIME_GIT_PROOF_BYTES = 2 * 1024 * 1024
PROFILE_ROUTE_TRACE_TAG = "little-mester-profile-control"
PROFILE_ROUTE_TRACE_OPERATIONS = frozenset({"ssh", "tui"})
PROFILE_ROUTE_TRACE_PHASES = frozenset({
    "request_received", "maintenance_lock_wait",
    "maintenance_lock_acquired", "owner_authorized", "profile_lock_wait",
    "profile_lock_acquired", "profile_resolve_started", "profile_resolved",
    "ssh_artifacts_verified", "runtime_lease_wait", "runtime_lease_acquired",
    "terminal_stdio_verified", "privileges_dropped", "ssh_exec_started",
    "ssh_exec_returned", "helper_refused",
})
QMP_STOP_SECONDS = 18.0
LEGACY_PROFILE_BASE_MANIFEST = hashlib.sha256(
    b"little-mester-approved-noble-base-v1\0"
    b"https://cloud-images.ubuntu.com/releases/noble/release-20261017/"
    b"ubuntu-24.04-server-cloudimg-amd64.img\0"
    b"04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94\0"
    b"3758096384\0qcow2\0read-only\n").hexdigest()
PROFILE_BASE_MANIFEST = hashlib.sha256(
    b"little-mester-approved-resolute-base-v1\0"
    b"https://cloud-images.ubuntu.com/releases/resolute/release-20261129/"
    b"ubuntu-26.04-server-cloudimg-amd64.img\0"
    b"28e6cfe70a195c262710462f8047639f7948b48adcb4a3f1417fe1a53850ab6d\0"
    b"3758096384\0qcow2\0read-only\n").hexdigest()
PROFILE_BASE_MANIFESTS = {
    "04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94":
        LEGACY_PROFILE_BASE_MANIFEST,
    "28e6cfe70a195c262710462f8047639f7948b48adcb4a3f1417fe1a53850ab6d":
        PROFILE_BASE_MANIFEST,
}
PROFILE_CGROUP_OVERHEAD_MIB = 1024
PROFILE_HOST_RESERVE_BYTES = 2048 * 1024 * 1024
PROFILE_CONTROL_API = 3
PROFILE_RUNTIME_API = 4
SUPPORTED_PROFILE_RUNTIME_APIS = frozenset({2, 3, PROFILE_RUNTIME_API})
PROFILE_GUEST_LOCAL_RUNTIME_API = 3
PROFILE_METRICS_PLUGIN_RUNTIME_API = 3
PROFILE_CONTROL_API_MIN = 3
PROFILE_CONTROL_API_MAX = 3
# These are deployed filesystem modes. Manifest git_mode normalizes executable
# versus non-executable; in particular deployed sudoers 0444 is git_mode 100644.
PROFILE_RUNTIME_FILES = {
    "lab-vm": 0o755,
    "agent/opencode/plugins/little-mester-exit-confirm/package.json": 0o644,
    "agent/opencode/plugins/little-mester-exit-confirm/tui.tsx": 0o644,
    "agent/opencode/plugins/little-mester-logo/package.json": 0o644,
    "agent/opencode/plugins/little-mester-logo/tui.tsx": 0o644,
    "agent/opencode/plugins/host-metrics-tui/package.json": 0o644,
    "agent/opencode/plugins/host-metrics-tui/tui.tsx": 0o644,
    "agent/opencode/plugins/host-metrics-tui/metrics-endpoint.js": 0o644,
    "agent/opencode/plugins/host-metrics-tui/metrics-endpoint.d.ts": 0o644,
    "agent/opencode/plugins/host-metrics-tui/metrics-state.js": 0o644,
    "agent/opencode/plugins/host-metrics-tui/metrics-state.d.ts": 0o644,
    "lib/vm/guest-user-dirs.py": 0o644,
    "lib/vm/guest-compatibility.py": 0o644,
    "lib/vm/parent-session-contract.py": 0o644,
    "lib/vm/opencode-version.py": 0o644,
    "lib/vm/opencode-cli-config.py": 0o644,
    "lib/vm/mcp-profile-settings.py": 0o644,
    "lib/vm/little-mester-mcp.cjs": 0o644,
    "lib/vm/parent-guest-probes.py": 0o644,
    "lib/vm/executable-policy.py": 0o644,
    "lib/vm/vm-stage-reporting.py": 0o644,
    "lib/vm/proxy.py": 0o644,
    "lib/vm/browser-auth-session.py": 0o644,
    "lib/vm/callback-listener.py": 0o644,
    "lib/vm/system-vm.py": 0o644,
    "lib/vm/cloud-init-status.py": 0o644,
    "lib/vm/vm-code-lock.py": 0o644,
    "lib/vm/system-vm-workspace.py": 0o644,
    "lib/vm/system-vm-metrics.py": 0o644,
    "lib/vm/parent-metrics.py": 0o644,
    "lib/vm/parent-metrics-collect.py": 0o644,
    "lib/vm/vm-instance.py": 0o644,
    "lib/vm/profile-control-core.py": 0o644,
    "lib/vm/parent-qemu.py": 0o644,
    "lib/vm/parent-provision.py": 0o644,
    "lib/vm/guest-bootstrap.py": 0o644,
    "lib/vm/host-metrics-contract.py": 0o644,
    "tools/vm-owner-acceptance": 0o755,
    "lib/vm/host-launcher.sh": 0o644,
    "lib/vm/desktop-session-env.sh": 0o644,
    "lib/vm/cloud-init.sh": 0o644,
    "lib/vm/bounded-log.py": 0o644,
    "lib/vm/virtiofs-socket.py": 0o644,
    "lib/vm/profile-control.py": 0o644,
    "lib/vm/profile-virtiofs-root.json": 0o644,
    "lib/vm/runtime-root.py": 0o644,
    "lib/vm/system-acceptance.py": 0o644,
    "lib/vm/tui-acceptance.py": 0o644,
    "lib/vm/host-dependencies.py": 0o644,
    "tools/vm-system-install": 0o755,
    "systemd/little-mester-vm.service.d/90-code-update-guard.conf": 0o644,
    "systemd/little-mester-vm-proxy.service.d/90-code-update-guard.conf": 0o644,
    "systemd/little-mester-vm-workspace.service.d/90-code-update-guard.conf": 0o644,
    "systemd/little-mester-vm-metrics.service.d/90-code-update-guard.conf": 0o644,
    "systemd/little-mester-vm.service.d/95-profile-exclusion.conf": 0o644,
    "systemd/little-mester-vm-proxy.service.d/95-profile-exclusion.conf": 0o644,
    "systemd/little-mester-vm-workspace.service.d/95-profile-exclusion.conf": 0o644,
    "systemd/little-mester-vm-metrics.service.d/95-profile-exclusion.conf": 0o644,
    "systemd-tmpfiles/little-mester-vm-control.conf": 0o644,
    "sudoers/little-mester-vm-profile-control": 0o444,
}
PRE_CONVERGENCE_SINGLETON_FILES = {
    # Exact fixed-singleton files removed from newly installed profile runtimes.
    # Kept as inventory data only so old exact-SHA trees remain verifiable.
    "lib/vm/code-update-transaction.py": 0o644,
    "systemd/little-mester-vm.service": 0o644,
    "systemd/little-mester-vm-proxy.service": 0o644,
    "systemd/little-mester-vm-workspace.service": 0o644,
    "systemd/little-mester-vm-metrics.service": 0o644,
    "sudoers/little-mester-vm": 0o444,
}
PRE_CONVERGENCE_API3_INVENTORY_SHA256 = (
    "a32b4be9e707f80c55a21082f31dc0bccb2d7439429255baffccfe11042f17e3")
PRE_RETIREMENT_PARENT_LIFECYCLE_FILES = {
    # Frozen compatibility inventory for historical API-2 runtimes. These
    # modules are no longer copied into newly installed profile runtimes.
    "lib/vm/parent-state.py": 0o644,
    "lib/vm/parent-launcher.py": 0o644,
    "lib/vm/parent-gate.py": 0o644,
    "lib/vm/parent-supervisor.py": 0o644,
    "scripts/parent-readonly-safety-gate.py": 0o644,
}
PRE_RETIREMENT_API2_INVENTORY_SHA256 = (
    "237ec1526e8866081b040d302f4d13a8528fc8d4938a3b488abe4ddd16de4abf")
LEGACY_PROFILE_RUNTIME_FILES = {
    # Runtime API 2 deployments before native OpenCode settings included this
    # now-retired preference helper. Accept it only in exact legacy inventories.
    "lib/vm/guest-opencode-preferences.py": 0o644,
}
SHARED_RUNTIME_ROOT_API = 1
PROFILE_RUNTIME_DIRECTORIES = tuple(sorted({
    str(parent)
    for relative in PROFILE_RUNTIME_FILES
    for parent in pathlib.PurePosixPath(relative).parents
    if str(parent) != "."
}))
PROFILE_VIRTIOFS_ROOT = pathlib.Path("/usr/lib/little-mester-vm/virtiofs-root")
PROFILE_VIRTIOFS_ROOT_RECIPE = pathlib.Path(
    "/usr/lib/little-mester-vm/profile-virtiofs-root.json")
PROFILE_VIRTIOFS_ROOT_MANIFEST = pathlib.Path(
    "/usr/lib/little-mester-vm/virtiofs-root/manifest.json")
PROFILE_VIRTIOFS_ROOT_RECIPE_SHA256 = (
    "d646d2730c278a3f21b0cd1e8bc8206d25fab14744c2552cbcfbc94041d52c97")
# Exact writable destination boundary. Payload bytes/modes are derived from the
# source and target runtimes' existing add_protected_session contract; this map
# is only the narrow safety allowlist, not a second source of asset contents.
PROFILE_UPDATABLE_GUEST_ASSETS = {
    "/etc/profile.d/little-mester-opencode.sh": 0o644,
    "/usr/local/bin/lm-opencode": 0o755,
    "/usr/local/libexec/lm-opencode": 0o755,
    "/usr/local/libexec/lm-opencode-auth": 0o755,
    "/usr/local/libexec/opencode-version.py": 0o644,
    "/usr/local/libexec/lm-opencode-cli-config.py": 0o644,
    "/usr/local/libexec/lm-guest-user-dirs.py": 0o644,
    "/usr/local/libexec/lm-parent-guest-probes.py": 0o644,
    "/usr/local/libexec/mcp-profile-settings.py": 0o644,
    "/usr/local/libexec/little-mester-mcp.cjs": 0o644,
    "/usr/local/libexec/lm-mcp-server": 0o755,
    "/etc/opencode/plugins/little-mester-logo/package.json": 0o644,
    "/etc/opencode/plugins/little-mester-logo/tui.tsx": 0o644,
}
PROFILE_OPTIONAL_OLD_GUEST_ASSETS = frozenset({
    "/usr/local/libexec/lm-opencode-cli-config.py",
    "/usr/local/libexec/opencode-version.py",
    "/usr/local/libexec/lm-guest-user-dirs.py",
    "/usr/local/libexec/lm-parent-guest-probes.py",
    "/usr/local/libexec/mcp-profile-settings.py",
    "/usr/local/libexec/little-mester-mcp.cjs",
    "/usr/local/libexec/lm-mcp-server",
    "/etc/opencode/plugins/little-mester-logo/package.json",
    "/etc/opencode/plugins/little-mester-logo/tui.tsx",
})
# The native-settings runtime was published after profiles had already been
# updated from the older runtime without refreshing these guest files. These
# exact bytes are migration inputs only: the update below replaces them with
# the target runtime's bytes, and the normal guest compatibility gate remains
# strict about the target digest.
PROFILE_LEGACY_GUEST_ASSET_SHA256 = {
    # Exact payloads rendered by the last native-settings runtime before the
    # terminal candidate. They allow same-pin recovery after a guest-only
    # partial migration; arbitrary historical or user bytes are never accepted.
    "/etc/profile.d/little-mester-opencode.sh": frozenset({
        "3167868698e247e64c9f377d20940610ffd82d0bced55e56cdd2c14f5470559e",
    }),
    "/usr/local/bin/lm-opencode": frozenset({
        "fbebbbcd215c4e42d8d197472cc56c004f9472d42d873dbbb0d161d3beb9f1fc",
    }),
    "/usr/local/libexec/lm-opencode": frozenset({
        "825dbe81e525b65e59b1a04e1227c1899dd3e8864742b7750cf184b6128d4406",
        "0478d4301b6224f69eff3ced0aa3141cb31ba21c66ff62f9eae873aeb2c5c9e5",
    }),
    "/usr/local/libexec/lm-opencode-auth": frozenset({
        "ec7ff3511847eebd8e309067a19ad407280c9eccbb3e62fdbdf077a45321d67a",
    }),
    "/usr/local/libexec/lm-opencode-cli-config.py": frozenset(),
    "/usr/local/libexec/lm-guest-user-dirs.py": frozenset(),
    "/usr/local/libexec/lm-parent-guest-probes.py": frozenset(),
}
PROFILE_GUEST_ASSET_MAX_BYTES = {
    "/usr/local/libexec/little-mester-mcp.cjs": 1024 * 1024,
}


def _profile_guest_asset_max_bytes(path: str) -> int:
    return PROFILE_GUEST_ASSET_MAX_BYTES.get(path, 64 * 1024)


def _mcp_settings_policy():
    path = FIXED_LIB / "mcp-profile-settings.py"
    spec = importlib.util.spec_from_file_location("profile_control_mcp_settings", path)
    if spec is None or spec.loader is None:
        raise Refused("native MCP settings policy is unavailable")
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as error:
        raise Refused("native MCP settings policy could not be loaded") from error
    return module

class Refused(RuntimeError):
    """A host/profile identity or lifecycle check failed closed."""


def _runtime_supports_guest_local(runtime_api: int) -> bool:
    return (type(runtime_api) is int
            and runtime_api in SUPPORTED_PROFILE_RUNTIME_APIS
            and runtime_api >= PROFILE_GUEST_LOCAL_RUNTIME_API)


def _profile_route_event(operation: str, phase: str, *, status: int | None = None) -> None:
    """Record only fixed, bounded SSH/TUI lifecycle markers; never affect the route."""
    if (operation not in PROFILE_ROUTE_TRACE_OPERATIONS
            or phase not in PROFILE_ROUTE_TRACE_PHASES
            or (status is not None and (type(status) is not int or not 0 <= status <= 255))):
        return
    message = f"lm_profile_route operation={operation} phase={phase}"
    if status is not None:
        message += f" status={status}"
    priority = syslog.LOG_AUTHPRIV | syslog.LOG_NOTICE
    payload = (
        f"<{priority}>{PROFILE_ROUTE_TRACE_TAG}[{os.getpid()}]: {message}"
    ).encode("ascii")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM
                           | socket.SOCK_NONBLOCK | socket.SOCK_CLOEXEC) as journal_socket:
            journal_socket.sendto(payload, "/dev/log")
    except Exception:
        # Nonblocking journald is diagnostic only; failure must not alter the SSH route.
        pass


class OwnerEnrollment(TypedDict):
    schema_version: int
    uid: int
    runtime_root: str


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise Refused(f"fixed VM helper is unavailable: {path.name}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _stage_reporting():
    """Load the installed shared reporter, never code from a candidate checkout."""
    path = FIXED_LIB / "vm-stage-reporting.py"
    if not path.exists() and pathlib.Path(__file__).with_name("vm-stage-reporting.py").is_file():
        # Source-tree execution is used by offline tests; the installed helper
        # resolves only the root-controlled system asset above.
        path = pathlib.Path(__file__).with_name("vm-stage-reporting.py")
    _check_protected_ancestry(path.parent)
    _require_regular(path, uid=0, gid=0, mode=0o644)
    return _load_module("profile_control_stage_reporting", path)


def _stage_reporting_warning() -> None:
    try:
        print("PROFILE_LIFECYCLE_PROGRESS_WARNING reason=reporting_unavailable",
              file=sys.stderr, flush=True)
    except OSError:
        pass


def _optional_stage_reporting():
    """Reporting is diagnostic only; lifecycle authorization stays mandatory."""
    try:
        reporting = _stage_reporting()
        timer = reporting.StageTimer(stream=sys.stderr)
        return reporting, timer
    except Exception:
        _stage_reporting_warning()
        return None, None


@contextlib.contextmanager
def _best_effort_timed_stage(timer, stage: Stage | None):
    context = None
    if timer is not None:
        try:
            context = timer.timed_stage(stage)
            context.__enter__()
        except Exception:
            context = None
            _stage_reporting_warning()
    try:
        yield
    except BaseException as error:
        if context is not None:
            try:
                context.__exit__(type(error), error, error.__traceback__)
            except Exception:
                _stage_reporting_warning()
        raise
    else:
        if context is not None:
            try:
                context.__exit__(None, None, None)
            except Exception:
                _stage_reporting_warning()


def _start_best_effort_stage(timer, stage: Stage | None):
    if timer is None:
        return None
    try:
        return timer.start_stage(stage)
    except Exception:
        _stage_reporting_warning()
        return None


def _finish_best_effort_stage(timer, stage: Stage | None, started, outcome: str) -> None:
    if timer is None or started is None:
        return
    try:
        timer.end_stage(stage, started, outcome)
    except Exception:
        _stage_reporting_warning()


class _BestEffortStageProgress:
    """Keep a failed diagnostic stream from interrupting an active systemd start."""

    def __init__(self, timer):
        self.timer = timer

    @property
    def interactive(self) -> bool:
        return bool(getattr(self.timer, "interactive", False))

    def progress(self, stage: Stage, *, elapsed_ms: int, **fields) -> None:
        if self.timer is None:
            return
        try:
            self.timer.progress(stage, elapsed_ms=elapsed_ms, **fields)
        except Exception:
            self.timer = None
            _stage_reporting_warning()


def _lib_path(name: str, instance=None) -> pathlib.Path:
    if instance is not None and getattr(instance, "kind", None) == "profile":
        relative = f"lib/vm/{name}"
        if relative not in PROFILE_RUNTIME_FILES:
            raise Refused("profile runtime asset is outside its fixed inventory")
        path = _runtime_root() / instance.runtime_sha / relative
        _check_protected_ancestry(path.parent)
        _require_regular(path, uid=0, gid=0,
                        mode=PROFILE_RUNTIME_FILES[relative])
        return path
    local = pathlib.Path(__file__).resolve().parent / name
    if local.is_file():
        return local
    return FIXED_LIB / name


def _core():
    # Keep the signed control core adjacent to this entrypoint. In production
    # both are installed from the authenticated bundle under /usr/libexec;
    # never fall back to the singleton VM's similarly named module.
    path = pathlib.Path(__file__).resolve().parent / "profile-control-core.py"
    core = _load_module("profile_control_core_runtime", path)
    core.FIXED_LIB = FIXED_LIB
    return core


def _runtime_module_source(instance, relative: str,
                           expected_manifest_sha256: str) -> tuple[pathlib.Path, bytes]:
    """Read one manifest-listed runtime module without following its final path."""
    runtime_root = _runtime_root()
    root = runtime_root / instance.runtime_sha
    if relative not in PROFILE_RUNTIME_FILES:
        raise Refused("profile runtime asset is outside its fixed inventory")
    manifest_path = root / "manifest.json"
    raw_manifest = _read_bounded(manifest_path, uid=0, mode=0o444, limit=1024 * 1024)
    if hashlib.sha256(raw_manifest).hexdigest() != expected_manifest_sha256:
        raise Refused("pinned profile runtime manifest changed before module loading")
    try:
        manifest = json.loads(raw_manifest, object_pairs_hook=_reject_duplicate_pairs)
    except (UnicodeError, json.JSONDecodeError, Refused) as error:
        raise Refused("pinned profile runtime manifest is malformed before module loading") from error
    if type(manifest) is not dict or manifest.get("commit_sha") != instance.runtime_sha:
        raise Refused("pinned profile runtime manifest selects a different SHA")
    rows = manifest.get("files")
    matches = ([row for row in rows if type(row) is dict and row.get("path") == relative]
               if type(rows) is list else [])
    if (len(matches) != 1 or set(matches[0]) != {"path", "git_mode", "sha256"}
            or matches[0]["git_mode"] != "100644"
            or not isinstance(matches[0]["sha256"], str)
            or re.fullmatch(r"[0-9a-f]{64}", matches[0]["sha256"]) is None):
        raise Refused("selected profile provisioner is absent from its verified runtime inventory")

    path = _lib_path(pathlib.PurePosixPath(relative).name, instance)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError as error:
        raise Refused("selected profile provisioner is unavailable") from error
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != PROFILE_RUNTIME_FILES[relative]
                or info.st_nlink != 1 or info.st_size < 0 or info.st_size > 4 * 1024 * 1024):
            raise Refused("selected profile provisioner has unsafe metadata")
        payload = bytearray()
        while block := os.read(fd, min(65536, 4 * 1024 * 1024 + 1 - len(payload))):
            payload.extend(block)
            if len(payload) > 4 * 1024 * 1024:
                raise Refused("selected profile provisioner exceeds its fixed bound")
        current = os.stat(path, follow_symlinks=False)
        if ((current.st_dev, current.st_ino) != (info.st_dev, info.st_ino)
                or hashlib.sha256(payload).hexdigest() != matches[0]["sha256"]):
            raise Refused("selected profile provisioner digest or identity differs from its manifest")
        return path, bytes(payload)
    finally:
        os.close(fd)


def _validate_provisioner_base_declaration(source: bytes, path: pathlib.Path,
                                           base_sha256: str) -> None:
    """Check the provisioner's literal base contract before executing its code."""
    core = _core()
    base = core.APPROVED_BASE_IMAGES.get(base_sha256)
    if base is None:
        raise Refused("profile selects an unapproved base image")
    expected = {
        "IMAGE_URL": base["url"],
        "IMAGE_SHA256": base_sha256,
        "PROFILE_BASE_VIRTUAL_SIZE": base["virtual_size"],
    }
    try:
        tree = ast.parse(source, filename=str(path), mode="exec")
    except (SyntaxError, ValueError) as error:
        raise Refused("selected profile provisioner source is invalid") from error
    observed = {}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
        else:
            continue
        names = [target.id for target in targets if isinstance(target, ast.Name)]
        for name in names:
            if name not in expected:
                continue
            if name in observed:
                raise Refused("selected profile provisioner repeats its approved-base declaration")
            value = node.value
            if value is None:
                raise Refused("selected profile provisioner base declaration is not literal")
            try:
                observed[name] = ast.literal_eval(value)
            except (ValueError, TypeError) as error:
                raise Refused("selected profile provisioner base declaration is not literal") from error
    if observed != expected:
        raise Refused("selected profile provisioner base contract differs from signed policy")


class _VerifiedRuntimeSourceLoader(importlib.abc.SourceLoader):
    """Import only the exact source bytes already checked against a pinned SHA."""

    def __init__(self, name: str, path: pathlib.Path, source: bytes):
        self._name = name
        self._path = path
        self._source = source

    def get_filename(self, fullname: str) -> str:
        if fullname != self._name:
            raise ImportError("verified runtime loader received a different module name")
        return str(self._path)

    def get_data(self, path: str) -> bytes:
        if pathlib.Path(path) != self._path:
            raise OSError("verified runtime loader refuses uncaptured source paths")
        return self._source

    def path_stats(self, path: str) -> dict[str, int]:
        if pathlib.Path(path) != self._path:
            raise OSError("verified runtime loader refuses uncaptured module paths")
        return {"mtime": 0, "size": len(self._source)}

    def set_data(self, path: str, data: bytes, *, _mode: int = 0o666) -> None:
        # Pinned runtime imports must not create bytecode next to immutable assets.
        return None


def _load_profile_provisioner(instance, expected_manifest_sha256: str,
                              base_sha256: str):
    path, source = _runtime_module_source(
        instance, "lib/vm/parent-provision.py", expected_manifest_sha256)
    _validate_provisioner_base_declaration(source, path, base_sha256)
    name = f"profile_control_provision_runtime_{instance.runtime_sha}"
    module = sys.modules.get(name)
    if module is not None:
        if pathlib.Path(getattr(module, "__file__", "")) != path:
            raise Refused("cached profile provisioner is not from its selected runtime SHA")
    else:
        loader = _VerifiedRuntimeSourceLoader(name, path, source)
        spec = importlib.util.spec_from_file_location(name, path, loader=loader)
        if spec is None:
            raise Refused("selected profile provisioner could not be assigned an import spec")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        try:
            loader.exec_module(module)
        except BaseException as error:
            sys.modules.pop(name, None)
            raise Refused("selected profile provisioner could not be loaded") from error
    core = _core()
    base = core.APPROVED_BASE_IMAGES.get(base_sha256)
    if (base is None
            or getattr(module, "IMAGE_URL", None) != base["url"]
            or getattr(module, "IMAGE_SHA256", None) != base_sha256
            or type(getattr(module, "PROFILE_BASE_VIRTUAL_SIZE", None)) is not int
            or module.PROFILE_BASE_VIRTUAL_SIZE != base["virtual_size"]):
        sys.modules.pop(name, None)
        raise Refused("selected profile provisioner base contract differs from signed policy")
    # Historical API-2 provisioners also contain the old persistent-parent
    # disk-creation operation. Keep its exact-SHA code verifiable, but expose
    # only the shared base/overlay primitives used by named profiles.
    capability_names = (
        "Refused", "IMAGE_URL", "IMAGE_SHA256", "PROFILE_BASE_VIRTUAL_SIZE",
        "verify_approved_profile_base_fd", "validate_profile_base_info",
        "create_profile_overlay", "validate_profile_overlay_info",
    )
    return SimpleNamespace(
        __file__=str(path),
        **{key: getattr(module, key) for key in capability_names
           if hasattr(module, key)})


@contextlib.contextmanager
def _provision(instance, *, expected_manifest_sha256: str,
               base_sha256: str | None = None):
    """Lease and load only the provisioner selected by a profile's recorded SHA."""
    if (getattr(instance, "kind", None) != "profile"
            or not isinstance(getattr(instance, "runtime_sha", None), str)
            or re.fullmatch(r"[0-9a-f]{40}", instance.runtime_sha) is None
            or not isinstance(expected_manifest_sha256, str)
            or re.fullmatch(r"[0-9a-f]{64}", expected_manifest_sha256) is None):
        raise Refused("profile provisioner context has no validated runtime identity")
    sha_fd = _take_sha_lock(instance.runtime_sha, exclusive=False, create=True)
    try:
        manifest_sha256 = _runtime_manifest(instance.runtime_sha)
        if manifest_sha256 != expected_manifest_sha256:
            raise Refused("pinned profile runtime no longer matches its recorded manifest")
        if base_sha256 is None:
            base_sha256 = _core()._approved_base_digest()
        provision = _load_profile_provisioner(
            instance, manifest_sha256, base_sha256)
        yield provision
    finally:
        os.close(sha_fd)


def _system_vm(instance):
    """Expose only profile capabilities from the runtime pinned by a profile."""
    runtime_sha = getattr(instance, "runtime_sha", None)
    if (getattr(instance, "kind", None) != "profile"
            or not isinstance(runtime_sha, str)
            or re.fullmatch(r"[0-9a-f]{40}", runtime_sha) is None):
        raise Refused("profile lifecycle implementation requires a named-profile runtime pin")
    module = _load_module(
        "profile_control_system_vm_lifecycle_" + runtime_sha,
        _lib_path("system-vm.py", instance))
    # API-2/API-3 trees remain valid immutable runtime pins. Their historical
    # system-vm.py also contains a direct singleton CLI, but the fixed profile
    # helper must never expose that CLI or its service/shutdown entrypoints.
    capability_names = (
        "Refused", "SSH_READY_TIMEOUT", "read_proxy_port", "exec_qemu",
        "exec_metrics", "metrics_ready", "_open_qemu_readiness_pidfd",
        "_ensure_guest_ready", "guest_command_shell_line", "run_guest_command",
        "run_interactive_guest_ssh",
    )
    return SimpleNamespace(**{
        name: getattr(module, name)
        for name in capability_names
        if hasattr(module, name)
    })


@contextlib.contextmanager
def _system_vm_lease(instance, mapping: dict):
    """Verify and lease a selected lifecycle module for its full import/use scope."""
    runtime = mapping.get("runtime") if isinstance(mapping, dict) else None
    if (getattr(instance, "kind", None) != "profile"
            or not isinstance(runtime, dict)
            or runtime.get("sha") != getattr(instance, "runtime_sha", None)
            or not isinstance(runtime.get("manifest_sha256"), str)):
        raise Refused("profile lifecycle implementation has no matching recorded runtime identity")
    runtime_sha = runtime["sha"]
    lock_fd = _take_sha_lock(runtime_sha, exclusive=False, create=True)
    try:
        manifest_sha256 = _runtime_manifest(runtime_sha)
        if manifest_sha256 != runtime["manifest_sha256"]:
            raise Refused("pinned profile runtime no longer matches its recorded manifest")
        lifecycle = _system_vm(instance)
        yield lifecycle
    finally:
        os.close(lock_fd)


def _code_lock_policy():
    """Load the shared lock primitive independently of singleton VM installation."""
    path = FIXED_LIB / "vm-code-lock.py"
    _check_protected_ancestry(path.parent)
    _require_regular(path, uid=0, gid=0, mode=0o644)
    return _load_module("profile_control_code_lock_policy", path)


def _workspace_policy(instance):
    if getattr(instance, "kind", None) == "profile":
        # This adapter is a separately installed shared-control asset rather
        # than a file from the immutable runtime. Authenticate the complete
        # manifest/receipt before executing it.
        _verify_control_manifest(required=True)
        path = PROFILE_WORKSPACE_ADAPTER
        _check_protected_ancestry(path.parent)
        _require_regular(path, uid=0, gid=0, mode=_control_asset_inventory()[path])
        return _load_module("profile_control_workspace_policy_shared", path)
    return _load_module("profile_control_workspace_policy",
                        _lib_path("system-vm-workspace.py", instance))


def _safe_root_dir(path: pathlib.Path, *, uid: int = 0, gid: int = 0,
                   mode: int | None = None) -> os.stat_result:
    try:
        info = os.lstat(path)
    except OSError as error:
        raise Refused(f"protected profile directory is unavailable: {path.name}") from error
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != uid or info.st_gid != gid
            or (mode is not None and stat.S_IMODE(info.st_mode) != mode)):
        raise Refused(f"protected profile directory has unsafe identity or mode: {path.name}")
    return info


def _check_protected_ancestry(path: pathlib.Path) -> None:
    if not path.is_absolute():
        raise Refused("protected profile path is not absolute")
    current = pathlib.Path(path.anchor)
    for part in path.parts[1:]:
        current /= part
        try:
            info = os.lstat(current)
        except OSError as error:
            raise Refused(
                f"protected profile path ancestry is unavailable at {current} "
                f"(errno={error.errno if error.errno is not None else 'unknown'})") from error
        fixed_state_parent = pathlib.Path("/var/lib/little-mester-vm")
        if current == fixed_state_parent:
            try:
                fixed_state_gid = grp.getgrnam("lm-vm").gr_gid
            except KeyError as error:
                raise Refused("protected profile state parent group lm-vm is unavailable") from error
            fixed_state_mode = stat.S_IMODE(info.st_mode)
            fixed_state_ok = (info.st_gid == fixed_state_gid
                              and fixed_state_mode in (0o750, 0o751))
            if info.st_uid != 0:
                try:
                    legacy_uid = pwd.getpwnam("lm-vm").pw_uid
                except KeyError:
                    legacy_uid = -1
                fixed_state_ok = (fixed_state_ok and info.st_uid == legacy_uid
                                  and fixed_state_mode == 0o750)
            if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                    or not fixed_state_ok):
                raise Refused("protected profile state parent has unsafe identity or mode")
            continue
        reason = None
        if stat.S_ISLNK(info.st_mode):
            reason = "is a symbolic link"
        elif not stat.S_ISDIR(info.st_mode):
            reason = "is not a directory"
        elif info.st_uid != 0:
            reason = "is not owned by root"
        elif info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            reason = "is group- or world-writable"
        if reason is not None:
            component = current.name
            if re.fullmatch(r"[A-Za-z0-9_.@+-]{1,128}", component) is None:
                component = "<nonstandard>"
            raise Refused(
                "protected profile path ancestry is not root-controlled at "
                f"component {component}: {reason}")


def _mount_id_for_path(path: pathlib.Path) -> int:
    """Resolve a fixed absolute path against mountinfo without following links."""
    path = pathlib.Path(path)
    if not path.is_absolute() or ".." in path.parts or str(path) != os.path.normpath(str(path)):
        raise Refused("profile removal mount path is not canonical")
    try:
        with open("/proc/self/mountinfo", "r", encoding="ascii") as stream:
            payload = stream.read(1024 * 1024 + 1)
    except OSError as error:
        raise Refused("host mount table is unavailable for profile removal") from error
    if len(payload) > 1024 * 1024:
        raise Refused("host mount table exceeds its fixed profile-removal bound")
    best: tuple[int, int] | None = None
    for line in payload.splitlines():
        fields = line.split()
        if len(fields) < 10 or "-" not in fields:
            raise Refused("host mount table is malformed during profile removal")
        try:
            mount_id = int(fields[0])
        except ValueError as error:
            raise Refused("host mount table has an invalid mount ID") from error
        encoded = fields[4]
        for sequence, character in (("\\040", " "), ("\\011", "\t"),
                                    ("\\012", "\n"), ("\\134", "\\")):
            encoded = encoded.replace(sequence, character)
        mountpoint = pathlib.Path(encoded)
        if path == mountpoint or mountpoint in path.parents:
            if best is None or len(mountpoint.parts) > best[0]:
                best = (len(mountpoint.parts), mount_id)
    if best is None or best[1] <= 0:
        raise Refused("profile removal mount identity is unavailable")
    return best[1]


def _require_same_mount(path: pathlib.Path, parent: pathlib.Path, *, label: str) -> None:
    if _mount_id_for_path(path) != _mount_id_for_path(parent):
        raise Refused(f"profile removal refuses a mount boundary at {label}")


def _open_directory_nofollow(path: pathlib.Path) -> int:
    """Open an absolute directory one component at a time without following links."""
    if (not path.is_absolute() or ".." in path.parts
            or str(path) != os.path.normpath(str(path))):
        raise Refused("protected profile directory path is not canonical")
    try:
        current_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise Refused("filesystem root is unavailable for protected path traversal") from error
    try:
        for component in path.parts[1:]:
            try:
                next_fd = os.open(component, os.O_RDONLY | os.O_DIRECTORY
                                  | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=current_fd)
            except OSError as error:
                raise Refused("protected profile directory path changed during traversal") from error
            info = os.fstat(next_fd)
            if not stat.S_ISDIR(info.st_mode):
                os.close(next_fd)
                raise Refused("protected profile path component is not a directory")
            os.close(current_fd)
            current_fd = next_fd
        result = current_fd
        current_fd = -1
        return result
    finally:
        if current_fd >= 0:
            os.close(current_fd)


def _mkdir(path: pathlib.Path, *, uid: int = 0, gid: int = 0, mode: int = 0o700) -> None:
    _check_protected_ancestry(path.parent)
    try:
        path.mkdir(mode=mode)
    except FileExistsError as error:
        raise Refused(f"preserving pre-existing profile path: {path.name}") from error
    os.chown(path, uid, gid, follow_symlinks=False)
    os.chmod(path, mode, follow_symlinks=False)
    _safe_root_dir(path, uid=uid, gid=gid, mode=mode)


def _require_regular(path: pathlib.Path, *, uid: int, gid: int | None = None,
                     mode: int, digest: str | None = None) -> os.stat_result:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise Refused(f"profile artifact is unavailable: {path.name}") from error
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid
                or (gid is not None and info.st_gid != gid)
                or stat.S_IMODE(info.st_mode) != mode or info.st_nlink != 1):
            raise Refused(f"profile artifact identity or permissions are unsafe: {path.name}")
        if digest is not None and _sha256_fd(fd) != digest:
            raise Refused(f"profile artifact digest differs from its protected mapping: {path.name}")
        try:
            current = os.stat(path, follow_symlinks=False)
        except OSError as error:
            raise Refused(f"profile artifact path changed while opening: {path.name}") from error
        if (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino):
            raise Refused(f"profile artifact path changed while opening: {path.name}")
        return info
    finally:
        os.close(fd)


def _sha256_fd(fd: int) -> str:
    digest = hashlib.sha256()
    os.lseek(fd, 0, os.SEEK_SET)
    while block := os.read(fd, 1024 * 1024):
        digest.update(block)
    os.lseek(fd, 0, os.SEEK_SET)
    return digest.hexdigest()


def _file_record(path: pathlib.Path, *, uid: int, gid: int | None,
                 mode: int, digest: bool) -> dict[str, str]:
    """Record durable content pins, not reboot-volatile filesystem numbers."""
    info = _require_regular(path, uid=uid, gid=gid, mode=mode)
    result: dict[str, str] = {}
    if digest:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            opened = os.fstat(fd)
            if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                raise Refused(f"profile artifact changed while recording its pin: {path.name}")
            result["sha256"] = _sha256_fd(fd)
            current = os.stat(path, follow_symlinks=False)
            if (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino):
                raise Refused(f"profile artifact changed while recording its pin: {path.name}")
        finally:
            os.close(fd)
    return result


def _read_bounded(path: pathlib.Path, *, uid: int, mode: int, limit: int) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise Refused(f"protected profile file is unavailable: {path.name}") from error
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid
                or stat.S_IMODE(info.st_mode) != mode or info.st_nlink != 1
                or info.st_size < 0 or info.st_size > limit):
            raise Refused(f"protected profile file has unsafe identity or size: {path.name}")
        data = bytearray()
        while block := os.read(fd, min(8192, limit + 1 - len(data))):
            data.extend(block)
            if len(data) > limit:
                raise Refused(f"protected profile file exceeds its fixed bound: {path.name}")
        return bytes(data)
    finally:
        os.close(fd)


def _read_owner_record() -> OwnerEnrollment:
    try:
        info = os.lstat(OWNER_RECORD)
    except OSError as error:
        raise Refused("profile control is not enrolled for an owner") from error
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1 or info.st_size > 8192):
        raise Refused("profile-control owner enrollment is unsafe")
    try:
        record = json.loads(_read_bounded(OWNER_RECORD, uid=0, mode=0o600, limit=8192))
    except (UnicodeError, json.JSONDecodeError) as error:
        raise Refused("profile-control owner enrollment is malformed") from error
    if (not isinstance(record, dict)
            or set(record) != {"schema_version", "uid", "runtime_root"}
            or type(record["schema_version"]) is not int or record["schema_version"] != 2
            or type(record["uid"]) is not int or not 1 <= record["uid"] < 2**32 - 1
            or not isinstance(record["runtime_root"], str)):
        raise Refused("profile-control owner enrollment has an unsupported schema")
    runtime_root = pathlib.Path(record["runtime_root"])
    if (not runtime_root.is_absolute() or runtime_root.name != "v3"
            or str(runtime_root) != os.path.normpath(str(runtime_root))
            or ".." in runtime_root.parts or os.path.realpath(runtime_root) != str(runtime_root)):
        raise Refused("profile-control enrollment has an invalid protected runtime root")
    return OwnerEnrollment(schema_version=record["schema_version"], uid=record["uid"],
                           runtime_root=record["runtime_root"])


def _runtime_root() -> pathlib.Path:
    root = pathlib.Path(_read_owner_record()["runtime_root"])
    _check_protected_ancestry(root)
    return root


def _require_owner(caller_uid: int) -> None:
    if caller_uid == 0 or caller_uid != _read_owner_record()["uid"]:
        raise Refused("profile control request is not from the enrolled owner")
    try:
        owner = pwd.getpwuid(caller_uid)
        group = grp.getgrnam("lm-vm-control")
    except KeyError as error:
        raise Refused("profile-control owner group is unavailable") from error
    if owner.pw_gid != group.gr_gid and owner.pw_name not in group.gr_mem:
        raise Refused("profile control request lacks the enrolled owner group")
    if CODE_MARKER.exists() or CODE_MARKER.is_symlink():
        raise Refused("profile control is blocked by an incomplete fixed-code update")


def _take_code_lock(*, exclusive: bool = False) -> int:
    policy = _code_lock_policy()
    try:
        return policy.take_code_lock(exclusive=exclusive)
    except policy.Refused as error:
        raise Refused(str(error)) from error


def _take_control_lock(path: pathlib.Path, *, exclusive: bool, mode: int,
                       create: bool = False, create_root: bool = True,
                       read_only: bool = False) -> int:
    if os.geteuid() != 0 or path.parent != CONTROL_LOCK_ROOT:
        raise Refused("profile coordination lock requires a fixed root-owned path")
    if create_root:
        _ensure_control_lock_root()
    else:
        _check_protected_ancestry(CONTROL_LOCK_ROOT.parent)
        _safe_root_dir(CONTROL_LOCK_ROOT, mode=0o755)
    flags = (os.O_RDONLY if read_only else os.O_RDWR) | os.O_NOFOLLOW | os.O_CLOEXEC
    directory_fd = _open_directory_nofollow(CONTROL_LOCK_ROOT)
    try:
        created = False
        try:
            fd = os.open(path.name, flags | os.O_CREAT | os.O_EXCL, mode,
                         dir_fd=directory_fd) if create else os.open(
                             path.name, flags, dir_fd=directory_fd)
            created = create
        except FileExistsError:
            fd = os.open(path.name, flags, dir_fd=directory_fd)
    except FileNotFoundError as error:
        os.close(directory_fd)
        raise Refused("profile coordination lock is missing") from error
    except OSError as error:
        os.close(directory_fd)
        raise Refused("profile coordination lock is unavailable") from error
    try:
        info = os.fstat(fd)
        if created:
            os.fchown(fd, 0, 0)
            os.fchmod(fd, mode)
            os.fsync(fd)
            os.fsync(directory_fd)
            info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != mode or info.st_nlink != 1
                or info.st_size != 0):
            raise Refused("profile coordination lock has unsafe metadata")
        operation = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
        try:
            fcntl.flock(fd, operation | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise Refused("profile coordination lock is busy") from error
        return fd
    except BaseException:
        os.close(fd)
        raise
    finally:
        os.close(directory_fd)


def _take_host_admission_lock(*, exclusive: bool) -> int:
    return _take_control_lock(HOST_ADMISSION_LOCK, exclusive=exclusive,
                              mode=0o600, create=True)


def _take_maintenance_lock(*, exclusive: bool) -> int:
    return _take_control_lock(CONTROL_LOCK_ROOT / "maintenance.lock",
                              exclusive=exclusive, mode=0o600, create=True)


def _ensure_control_lock_root() -> None:
    """Create only the fixed root-owned lock directory, without following links."""
    try:
        run_fd = _open_directory_nofollow(pathlib.Path("/run"))
    except Refused as error:
        raise Refused("profile coordination runtime root is unsafe") from error
    try:
        run_info = os.fstat(run_fd)
        if (run_info.st_uid != 0 or stat.S_IMODE(run_info.st_mode) & 0o022):
            raise Refused("profile coordination runtime root has unsafe ownership or mode")
        try:
            os.mkdir(CONTROL_LOCK_ROOT.name, 0o755, dir_fd=run_fd)
            os.fsync(run_fd)
        except FileExistsError:
            pass
        except OSError as error:
            raise Refused("profile coordination lock directory cannot be created") from error
    finally:
        os.close(run_fd)
    _safe_root_dir(CONTROL_LOCK_ROOT, mode=0o755)


def _take_sha_lock(runtime_sha: str, *, exclusive: bool, create: bool = True) -> int:
    """Lease a SHA lock, recreating volatile state only for mutating/runtime use."""
    if re.fullmatch(r"[0-9a-f]{40}", runtime_sha) is None:
        raise Refused("runtime SHA lock selector is malformed")
    return _take_control_lock(
        CONTROL_LOCK_ROOT / f"{SHA_LOCK_PREFIX}{runtime_sha}.lock",
        exclusive=exclusive, mode=0o644, create=create, create_root=create,
        read_only=not create)


def _take_readonly_maintenance_lock() -> int:
    """Acquire existing coordination state only; profile verification must not create it."""
    return _take_control_lock(
        CONTROL_LOCK_ROOT / "maintenance.lock", exclusive=False, mode=0o600,
        create=False, create_root=False, read_only=True)


def _runtime_manifest(runtime_sha: str, *, root: pathlib.Path | None = None,
                      runtime_root: pathlib.Path | None = None) -> str:
    if not isinstance(runtime_sha, str) or re.fullmatch(r"[0-9a-f]{40}", runtime_sha) is None:
        raise Refused("profile runtime pin must be a complete lowercase commit SHA")
    runtime_root = _runtime_root() if runtime_root is None else runtime_root
    root = runtime_root / runtime_sha if root is None else root
    if root.parent != runtime_root or (root.name != runtime_sha
                                       and re.fullmatch(
                                           rf"\.gc-{runtime_sha}-[0-9a-f]{{32}}", root.name) is None):
        raise Refused("profile runtime tree selector is outside its fixed SHA/quarantine namespace")
    _check_protected_ancestry(root)
    try:
        root_fd = _open_directory_nofollow(root)
    except Refused as error:
        raise Refused("pinned profile runtime root is unsafe") from error
    try:
        root_info = os.fstat(root_fd)
        if (root_info.st_uid != 0 or root_info.st_gid != 0
                or stat.S_IMODE(root_info.st_mode) != 0o755):
            raise Refused("pinned profile runtime root has unsafe metadata")
        try:
            manifest_fd = os.open("manifest.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                  dir_fd=root_fd)
        except OSError as error:
            raise Refused("pinned profile runtime manager manifest is unavailable") from error
        try:
            manifest_info = os.fstat(manifest_fd)
            if (not stat.S_ISREG(manifest_info.st_mode) or manifest_info.st_uid != 0
                    or manifest_info.st_gid != 0 or stat.S_IMODE(manifest_info.st_mode) != 0o444
                    or manifest_info.st_nlink != 1 or not 0 < manifest_info.st_size <= 1024 * 1024):
                raise Refused("pinned profile runtime manager manifest has unsafe metadata")
            raw_manifest = bytearray()
            while block := os.read(manifest_fd, min(65536, 1024 * 1024 + 1 - len(raw_manifest))):
                raw_manifest.extend(block)
                if len(raw_manifest) > 1024 * 1024:
                    raise Refused("pinned profile runtime manager manifest exceeds its fixed bound")
            manifest_path_info = os.stat("manifest.json", dir_fd=root_fd, follow_symlinks=False)
            if ((manifest_path_info.st_dev, manifest_path_info.st_ino)
                    != (manifest_info.st_dev, manifest_info.st_ino)):
                raise Refused("pinned profile runtime manager manifest changed while reading")
        finally:
            os.close(manifest_fd)
        try:
            manifest = json.loads(bytes(raw_manifest), object_pairs_hook=_reject_duplicate_pairs)
        except (UnicodeError, json.JSONDecodeError, Refused) as error:
            raise Refused("pinned profile runtime manager manifest is malformed") from error
        required_keys = {"schema_version", "commit_sha", "profile_runtime_api",
                         "control_helper_api_min", "control_helper_api_max", "files"}
        if (type(manifest) is not dict or set(manifest) != required_keys
                or type(manifest["schema_version"]) is not int
                or manifest["schema_version"] != 1 or manifest["commit_sha"] != runtime_sha
                or type(manifest["profile_runtime_api"]) is not int
                or manifest["profile_runtime_api"] not in SUPPORTED_PROFILE_RUNTIME_APIS
                or type(manifest["control_helper_api_min"]) is not int
                or type(manifest["control_helper_api_max"]) is not int
                or manifest["control_helper_api_min"] > manifest["control_helper_api_max"]
                or not manifest["control_helper_api_min"] <= PROFILE_CONTROL_API
                <= manifest["control_helper_api_max"]
                or not isinstance(manifest["files"], list)):
            raise Refused("pinned profile runtime manager manifest has an unsupported schema")
        if not all(type(row) is dict and type(row.get("path")) is str
                   for row in manifest["files"]):
            raise Refused("pinned profile runtime file inventory is malformed")
        manifest_paths = sorted(row["path"] for row in manifest["files"])
        inventories = _runtime_install_inventory()
        selected_inventory = next(
            (inventory for inventory in inventories.values()
             if manifest_paths == sorted(inventory)), None)
        if selected_inventory is None:
            raise Refused("pinned profile runtime file inventory is incomplete or has extras")
        expected_runtime_api = _runtime_inventory_api(selected_inventory, inventories)
        if manifest["profile_runtime_api"] != expected_runtime_api:
            raise Refused("pinned profile runtime API does not match its exact file inventory")
        expected_paths = sorted(selected_inventory)
        selected_directories = {
            str(parent)
            for relative in selected_inventory
            for parent in pathlib.PurePosixPath(relative).parents
            if str(parent) != "."
        }
        file_rows: dict[str, dict] = {}
        normalized_rows = []
        for row in manifest["files"]:
            if (type(row) is not dict or set(row) != {"path", "git_mode", "sha256"}
                    or not isinstance(row["path"], str)
                    or row["path"] in file_rows
                    or not isinstance(row["git_mode"], str)
                    or not isinstance(row["sha256"], str)
                    or re.fullmatch(r"[0-9a-f]{64}", row["sha256"]) is None):
                raise Refused("pinned profile runtime file inventory is malformed")
            expected_mode = selected_inventory.get(row["path"])
            expected_git_mode = "100755" if expected_mode == 0o755 else "100644"
            if expected_mode is None or row["git_mode"] != expected_git_mode:
                raise Refused("pinned profile runtime file path or mode differs from policy")
            file_rows[row["path"]] = row
            normalized_rows.append(row)
        if sorted(file_rows) != expected_paths:
            raise Refused("pinned profile runtime file inventory is incomplete or has extras")
        if manifest["files"] != sorted(normalized_rows, key=lambda row: row["path"]):
            raise Refused("pinned profile runtime file inventory is not canonically ordered")
        manifest_digest = hashlib.sha256(raw_manifest).hexdigest()
        canonical_manifest = (json.dumps(manifest, sort_keys=True, separators=(",", ":"),
                                          ensure_ascii=True) + "\n").encode("ascii")
        if bytes(raw_manifest) != canonical_manifest:
            raise Refused("pinned profile runtime manager manifest is not canonically encoded")

        actual_files: set[str] = set()
        actual_directories: set[str] = set()

        def walk(directory_fd: int, prefix: str) -> None:
            try:
                names = os.listdir(directory_fd)
            except OSError as error:
                raise Refused("pinned profile runtime tree cannot be fully enumerated") from error
            for entry in names:
                if entry in (".", "..") or "/" in entry or "\0" in entry:
                    raise Refused("pinned profile runtime contains an unsafe name")
                relative = f"{prefix}/{entry}" if prefix else entry
                try:
                    info = os.stat(entry, dir_fd=directory_fd, follow_symlinks=False)
                except OSError as error:
                    raise Refused("pinned profile runtime changed during inventory") from error
                if stat.S_ISDIR(info.st_mode):
                    failures = []
                    if relative not in selected_directories:
                        failures.append("not-in-inventory")
                    if info.st_uid != 0:
                        failures.append("uid")
                    if info.st_gid != 0:
                        failures.append("gid")
                    if stat.S_IMODE(info.st_mode) != 0o755:
                        failures.append("mode")
                    if failures:
                        diagnostic_path = ascii(relative)
                        if len(diagnostic_path) > 512:
                            diagnostic_path = ascii(relative[:128])[:-1] + "...' (truncated)"
                        expected_directory = "type=directory uid=0 gid=0 mode=0755"
                        if relative not in selected_directories:
                            expected_directory = (
                                "absent (not in fixed directory inventory); " + expected_directory)
                        raise Refused(
                            "pinned profile runtime directory differs: "
                            f"path={diagnostic_path} failed={','.join(failures)} "
                            f"observed[type={stat.filemode(info.st_mode)} uid={info.st_uid} "
                            f"gid={info.st_gid} mode={stat.S_IMODE(info.st_mode):04o} "
                            f"dev={info.st_dev} ino={info.st_ino}] "
                            f"expected[{expected_directory}]")
                    try:
                        child_fd = os.open(entry, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                                           | os.O_CLOEXEC, dir_fd=directory_fd)
                    except OSError as error:
                        raise Refused("pinned profile runtime directory changed during inventory") from error
                    try:
                        child_info = os.fstat(child_fd)
                        if (child_info.st_dev, child_info.st_ino) != (info.st_dev, info.st_ino):
                            raise Refused("pinned profile runtime directory identity changed")
                        actual_directories.add(relative)
                        walk(child_fd, relative)
                    finally:
                        os.close(child_fd)
                    continue
                if relative == "manifest.json":
                    actual_files.add(relative)
                    continue
                expected = file_rows.get(relative)
                if (expected is None or not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                        or info.st_gid != 0
                        or stat.S_IMODE(info.st_mode) != selected_inventory[relative]
                        or info.st_nlink != 1 or info.st_size > 4 * 1024 * 1024):
                    raise Refused("pinned profile runtime has an unexpected or unsafe file")
                try:
                    fd = os.open(entry, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                 dir_fd=directory_fd)
                except OSError as error:
                    raise Refused("pinned profile runtime file changed during inventory") from error
                try:
                    opened = os.fstat(fd)
                    if ((opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)
                            or _sha256_fd(fd) != expected["sha256"]):
                        raise Refused("pinned profile runtime file digest or identity changed")
                    current = os.stat(entry, dir_fd=directory_fd, follow_symlinks=False)
                    if ((current.st_dev, current.st_ino) != (info.st_dev, info.st_ino)):
                        raise Refused("pinned profile runtime file changed after hashing")
                finally:
                    os.close(fd)
                actual_files.add(relative)

        walk(root_fd, "")
        if (actual_directories != selected_directories
                or actual_files != set(expected_paths) | {"manifest.json"}):
            raise Refused("pinned profile runtime tree differs from its immutable manifest")
        root_current = os.stat(root, follow_symlinks=False)
        if (root_current.st_dev, root_current.st_ino) != (root_info.st_dev, root_info.st_ino):
            raise Refused("pinned profile runtime root changed during verification")
        return manifest_digest
    finally:
        os.close(root_fd)


def _runtime_manifest_api(runtime_sha: str) -> int:
    """Return the declared API of a runtime after the complete immutable-tree check."""
    _runtime_manifest(runtime_sha)
    path = _runtime_root() / runtime_sha / "manifest.json"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                    or stat.S_IMODE(info.st_mode) != 0o444 or info.st_nlink != 1
                    or not 0 < info.st_size <= 1024 * 1024):
                raise Refused("pinned runtime API manifest has unsafe metadata")
            raw = bytearray()
            while block := os.read(fd, min(65536, 1024 * 1024 + 1 - len(raw))):
                raw.extend(block)
                if len(raw) > 1024 * 1024:
                    raise Refused("pinned runtime API manifest exceeds its fixed bound")
        finally:
            os.close(fd)
        manifest = json.loads(bytes(raw), object_pairs_hook=_reject_duplicate_pairs)
    except (OSError, UnicodeError, json.JSONDecodeError, Refused) as error:
        if isinstance(error, Refused):
            raise
        raise Refused("pinned runtime API manifest is unavailable") from error
    api = manifest.get("profile_runtime_api") if type(manifest) is dict else None
    if type(api) is not int or api not in SUPPORTED_PROFILE_RUNTIME_APIS:
        raise Refused("pinned runtime API is unsupported")
    return api


def _runtime_install_inventory() -> dict[str, dict[str, int]]:
    """Return exact current and explicitly supported historical runtime inventories."""
    current = dict(PROFILE_RUNTIME_FILES)
    pre_convergence_api3 = {**current, **PRE_CONVERGENCE_SINGLETON_FILES}
    pre_convergence_digest = hashlib.sha256(json.dumps(
        [[path, mode] for path, mode in sorted(pre_convergence_api3.items())],
        separators=(",", ":"), ensure_ascii=True).encode("ascii")).hexdigest()
    if pre_convergence_digest != PRE_CONVERGENCE_API3_INVENTORY_SHA256:
        raise Refused("frozen pre-convergence API-3 runtime inventory changed")
    # API-2 remains an exact data-only inventory. Do not derive its contents
    # from active runtime files: newly retired sources must not become
    # lifecycle authorities merely because old archives remain verifiable.
    historical = {**pre_convergence_api3, **PRE_RETIREMENT_PARENT_LIFECYCLE_FILES}
    historical_digest = hashlib.sha256(json.dumps(
        [[path, mode] for path, mode in sorted(historical.items())],
        separators=(",", ":"), ensure_ascii=True).encode("ascii")).hexdigest()
    if historical_digest != PRE_RETIREMENT_API2_INVENTORY_SHA256:
        raise Refused("frozen pre-retirement API-2 runtime inventory changed")
    paths = set(historical)
    new_opencode_assets = {
        "lib/vm/opencode-version.py",
        "agent/opencode/plugins/little-mester-logo/package.json",
        "agent/opencode/plugins/little-mester-logo/tui.tsx",
    }
    new_native_mcp_assets = {
        "lib/vm/mcp-profile-settings.py",
        "lib/vm/little-mester-mcp.cjs",
    }
    historical_sets = (
        paths - new_opencode_assets,
        paths - {"lib/vm/runtime-root.py", "lib/vm/vm-code-lock.py"},
        paths - {"lib/vm/vm-code-lock.py"},
        paths - {"lib/vm/tui-acceptance.py"},
        paths - {"lib/vm/tui-acceptance.py", "lib/vm/runtime-root.py",
                 "lib/vm/vm-code-lock.py"},
        paths - {"lib/vm/tui-acceptance.py", "lib/vm/vm-code-lock.py"},
    )
    inventories = {
        "current": current,
        "legacy-pre-convergence-api-3": pre_convergence_api3,
    }
    # Exact full API-2 payload that was installed immediately before parent
    # lifecycle modules were removed from new profile runtimes.
    inventories["legacy-pre-retirement-api-2"] = historical
    for index, selected in enumerate(historical_sets):
        inventories[f"legacy-{index}"] = {path: historical[path] for path in selected}
        inventories[f"legacy-pre-native-mcp-{index}"] = {
            path: historical[path] for path in selected - new_native_mcp_assets
        }
    legacy_current = {
        path: mode for path, mode in historical.items()
        if path not in new_native_mcp_assets
    }
    inventories["legacy-pre-native-mcp"] = legacy_current
    prior = {**legacy_current, **LEGACY_PROFILE_RUNTIME_FILES}
    inventories["legacy-preferences"] = prior
    # Older native-settings runtimes have the protected launcher but do not
    # ship the CLI-config composer introduced for the user-overridable suspend
    # default. Keep those exact archives eligible for normal runtime migration.
    legacy_cli_config = {
        path: mode for path, mode in legacy_current.items()
        if path != "lib/vm/opencode-cli-config.py"
    }
    inventories["legacy-native-settings"] = legacy_cli_config
    inventories["legacy-native-settings-pre-opencode-promotion"] = {
        path: mode for path, mode in legacy_cli_config.items()
        if path not in new_opencode_assets
    }
    inventories["legacy-native-settings-preferences"] = {
        **legacy_cli_config, **LEGACY_PROFILE_RUNTIME_FILES,
    }
    inventories["legacy-native-settings-preferences-pre-opencode-promotion"] = {
        path: mode
        for path, mode in inventories["legacy-native-settings-preferences"].items()
        if path not in new_opencode_assets
    }
    for index, selected in enumerate(historical_sets):
        inventories[f"legacy-preferences-{index}"] = {
            **{path: historical[path] for path in selected},
            **LEGACY_PROFILE_RUNTIME_FILES,
        }
        inventories[f"legacy-preferences-pre-opencode-promotion-{index}"] = {
            path: mode
            for path, mode in inventories[f"legacy-preferences-{index}"].items()
            if path not in new_opencode_assets
        }
        inventories[f"legacy-preferences-pre-native-mcp-{index}"] = {
            path: mode
            for path, mode in inventories[f"legacy-preferences-{index}"].items()
            if path not in new_native_mcp_assets
        }
        inventories[
            f"legacy-preferences-pre-opencode-promotion-pre-native-mcp-{index}"
        ] = {
            path: mode
            for path, mode in inventories[
                f"legacy-preferences-pre-opencode-promotion-{index}"
            ].items()
            if path not in new_native_mcp_assets
        }
    return inventories


def _runtime_inventory_api(
        selected: dict[str, int], inventories: dict[str, dict[str, int]]) -> int:
    """Bind current and frozen runtime shapes to their exact API generations."""
    if selected is inventories["current"]:
        return PROFILE_RUNTIME_API
    if selected is inventories["legacy-pre-convergence-api-3"]:
        return 3
    return 2


def _runtime_inventory_directories(inventory: dict[str, int]) -> set[str]:
    return {
        str(parent)
        for relative in inventory
        for parent in pathlib.PurePosixPath(relative).parents
        if str(parent) != "."
    }


def _all_runtime_inventory_directories(
        inventories: dict[str, dict[str, int]]) -> set[str]:
    return set().union(*(_runtime_inventory_directories(inventory)
                         for inventory in inventories.values()))


def _verify_existing_runtime_reuse(runtime_sha: str, archive_bytes: bytes,
                                   git_proof_bytes: bytes, *,
                                   runtime_root: pathlib.Path) -> None:
    """Authenticate a reuse request without staging or mutating an installed tree."""
    _runtime_manifest(runtime_sha, runtime_root=runtime_root)
    inventories = _runtime_install_inventory()
    allowed_directories = _all_runtime_inventory_directories(inventories)
    allowed_files = {
        path: mode for inventory in inventories.values() for path, mode in inventory.items()
    }
    observed_files: dict[str, tuple[int, str, str]] = {}
    observed_directories: set[str] = set()
    policy_source: bytes | None = None
    total_size = 0
    archive_stream = io.BytesIO(archive_bytes)
    try:
        archive = tarfile.open(fileobj=archive_stream, mode="r:")
        members = archive.getmembers()
    except (tarfile.TarError, OSError) as error:
        raise Refused("profile runtime archive is malformed") from error
    if any(archive_bytes[archive_stream.tell():]):
        raise Refused("profile runtime archive has nonzero trailing data")
    if not members or len(members) > len(allowed_files) * 2:
        raise Refused("profile runtime archive has an invalid member count")
    for member in members:
        name = member.name
        is_directory = member.isdir()
        path = pathlib.PurePosixPath(name)
        if (not name or not name.isascii() or "\\" in name or "\0" in name
                or name.startswith("/") or str(path) != name or ".." in path.parts
                or member.pax_headers):
            raise Refused("profile runtime archive contains a non-canonical path")
        if is_directory:
            if (name not in allowed_directories
                    or stat.S_IMODE(member.mode) != 0o755
                    or name in observed_directories or name in observed_files):
                raise Refused("profile runtime archive contains an unexpected directory")
            observed_directories.add(name)
            continue
        expected_mode = allowed_files.get(name)
        expected_git_mode = 0o755 if expected_mode == 0o755 else 0o644
        if (not member.isfile() or member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE)
                or expected_mode is None or stat.S_IMODE(member.mode) != expected_git_mode
                or member.size < 0 or member.size > 4 * 1024 * 1024
                or name in observed_files or name in observed_directories):
            raise Refused("profile runtime archive contains an unexpected path, type, mode, or size")
        total_size += member.size
        if total_size > 16 * 1024 * 1024:
            raise Refused("profile runtime archive exceeds its fixed total-size bound")
        source = archive.extractfile(member)
        if source is None:
            raise Refused("profile runtime archive member could not be read")
        digest = hashlib.sha256()
        git_digest = hashlib.sha1(usedforsecurity=False)
        git_digest.update(b"blob " + str(member.size).encode("ascii") + b"\0")
        content = bytearray() if name == "lib/vm/profile-control.py" else None
        remaining = member.size
        try:
            while remaining:
                block = source.read(min(65536, remaining))
                if not block:
                    raise Refused("profile runtime archive member is truncated")
                digest.update(block)
                git_digest.update(block)
                if content is not None:
                    content.extend(block)
                remaining -= len(block)
            if source.read(1):
                raise Refused("profile runtime archive member exceeds its declared size")
        finally:
            source.close()
        observed_files[name] = (expected_mode, digest.hexdigest(), git_digest.hexdigest())
        if content is not None:
            policy_source = bytes(content)

    selected_inventory = next((inventory for inventory in inventories.values()
                               if set(observed_files) == set(inventory)
                               and observed_directories
                               == _runtime_inventory_directories(inventory)), None)
    if selected_inventory is None:
        raise Refused("profile runtime archive does not contain one complete supported inventory")
    _verify_runtime_git_proof(runtime_sha, git_proof_bytes, observed_files)
    if policy_source is None:
        raise Refused("candidate profile runtime policy source is unavailable")
    runtime_api = _runtime_source_constant(policy_source, "PROFILE_RUNTIME_API")
    helper_min = _runtime_source_constant(policy_source, "PROFILE_CONTROL_API_MIN")
    helper_max = _runtime_source_constant(policy_source, "PROFILE_CONTROL_API_MAX")
    expected_runtime_api = _runtime_inventory_api(selected_inventory, inventories)
    if (runtime_api != expected_runtime_api or helper_min > helper_max
            or not helper_min <= PROFILE_CONTROL_API <= helper_max):
        raise Refused("candidate profile runtime API or helper range does not match its inventory")


def _runtime_source_constant(source: bytes, name: str) -> int:
    """Read one integer policy literal from candidate source without executing it."""
    try:
        tree = ast.parse(source.decode("utf-8", errors="strict"))
    except (UnicodeError, SyntaxError) as error:
        raise Refused("candidate profile runtime policy source is malformed") from error
    matches: list[ast.expr] = []
    for statement in tree.body:
        if isinstance(statement, ast.Assign) and any(
                isinstance(target, ast.Name) and target.id == name
                for target in statement.targets):
            matches.append(statement.value)
        elif (isinstance(statement, ast.AnnAssign)
              and isinstance(statement.target, ast.Name)
              and statement.target.id == name):
            if statement.value is None:
                raise Refused("candidate profile runtime policy literal has no value")
            matches.append(statement.value)
    if len(matches) != 1:
        raise Refused("candidate profile runtime policy literal is not unique")
    try:
        value = ast.literal_eval(matches[0])
    except (ValueError, TypeError, SyntaxError) as error:
        raise Refused("candidate profile runtime policy is not a literal") from error
    if type(value) is not int or value < 1:
        raise Refused("candidate profile runtime policy has an invalid value")
    return value


def _git_object_sha1(kind: bytes, payload: bytes) -> str:
    digest = hashlib.sha1(usedforsecurity=False)
    digest.update(kind + b" " + str(len(payload)).encode("ascii") + b"\0")
    digest.update(payload)
    return digest.hexdigest()


def _verify_runtime_git_proof(
        runtime_sha: str, proof_bytes: bytes,
        observed_files: dict[str, tuple[int, str, str]]) -> None:
    """Bind extracted archive file bytes to the exact requested Git commit tree."""
    if (not isinstance(proof_bytes, bytes) or not proof_bytes
            or len(proof_bytes) > MAX_RUNTIME_GIT_PROOF_BYTES
            or not proof_bytes.startswith(b"LMGITP1\0")):
        raise Refused("profile runtime Git proof is missing or outside its fixed bound")
    cursor = 8

    def take_u32() -> int:
        nonlocal cursor
        if cursor + 4 > len(proof_bytes):
            raise Refused("profile runtime Git proof is truncated")
        value = struct.unpack_from(">I", proof_bytes, cursor)[0]
        cursor += 4
        return value

    commit_size = take_u32()
    if not 1 <= commit_size <= 1024 * 1024 or cursor + commit_size > len(proof_bytes):
        raise Refused("profile runtime Git commit object has an invalid size")
    commit = proof_bytes[cursor:cursor + commit_size]
    cursor += commit_size
    if _git_object_sha1(b"commit", commit) != runtime_sha:
        raise Refused("profile runtime Git commit proof does not match the requested SHA")
    first_line = commit.split(b"\n", 1)[0]
    match = re.fullmatch(rb"tree ([0-9a-f]{40})", first_line)
    if match is None:
        raise Refused("profile runtime Git commit has no canonical root tree header")
    root_tree = match.group(1).decode("ascii")

    inventories = _runtime_install_inventory()
    selected_inventory = next(
        (inventory for inventory in inventories.values()
         if set(observed_files) == set(inventory)), None)
    if selected_inventory is None:
        raise Refused("profile runtime Git proof has no matching supported inventory")
    maximum_tree_count = len(_runtime_inventory_directories(selected_inventory)) + 1
    tree_count = take_u32()
    if not 1 <= tree_count <= maximum_tree_count:
        raise Refused("profile runtime Git proof has an invalid tree count")
    trees: dict[str, bytes] = {}
    for _ in range(tree_count):
        if cursor + 20 > len(proof_bytes):
            raise Refused("profile runtime Git tree proof is truncated")
        oid = proof_bytes[cursor:cursor + 20].hex()
        cursor += 20
        tree_size = take_u32()
        if not 1 <= tree_size <= 1024 * 1024 or cursor + tree_size > len(proof_bytes):
            raise Refused("profile runtime Git tree object has an invalid size")
        payload = proof_bytes[cursor:cursor + tree_size]
        cursor += tree_size
        if oid in trees or _git_object_sha1(b"tree", payload) != oid:
            raise Refused("profile runtime Git tree object identity is invalid")
        trees[oid] = payload
    if cursor != len(proof_bytes) or root_tree not in trees:
        raise Refused("profile runtime Git proof has trailing data or omits its root tree")

    parsed_trees: dict[str, dict[bytes, tuple[bytes, str]]] = {}

    def parse_tree(oid: str) -> dict[bytes, tuple[bytes, str]]:
        cached = parsed_trees.get(oid)
        if cached is not None:
            return cached
        payload = trees.get(oid)
        if payload is None:
            raise Refused("profile runtime Git proof omits a required ancestor tree")
        entries: dict[bytes, tuple[bytes, str]] = {}
        position = 0
        while position < len(payload):
            mode_end = payload.find(b" ", position)
            name_end = payload.find(b"\0", mode_end + 1 if mode_end >= 0 else position)
            if (mode_end <= position or name_end <= mode_end + 1
                    or name_end + 21 > len(payload)):
                raise Refused("profile runtime Git tree encoding is malformed")
            mode = payload[position:mode_end]
            name = payload[mode_end + 1:name_end]
            raw_oid = payload[name_end + 1:name_end + 21]
            if (mode not in (b"100644", b"100755", b"40000", b"120000", b"160000")
                    or b"/" in name or name in (b"", b".", b"..") or name in entries):
                raise Refused("profile runtime Git tree contains a malformed entry")
            entries[name] = (mode, raw_oid.hex())
            position = name_end + 21
        parsed_trees[oid] = entries
        return entries

    used_trees: set[str] = set()
    for relative, (mode, _sha256, blob_oid) in observed_files.items():
        components = pathlib.PurePosixPath(relative).parts
        tree_oid = root_tree
        for component in components[:-1]:
            used_trees.add(tree_oid)
            entry = parse_tree(tree_oid).get(component.encode("ascii"))
            if entry is None or entry[0] != b"40000":
                raise Refused("profile runtime Git tree path does not contain a required directory")
            tree_oid = entry[1]
        used_trees.add(tree_oid)
        entry = parse_tree(tree_oid).get(components[-1].encode("ascii"))
        allowed_git_modes = ((b"100755",) if mode == 0o755
                             else (b"100644", b"100755"))
        if entry is None or entry[0] not in allowed_git_modes or entry[1] != blob_oid:
            raise Refused("profile runtime archive bytes do not match the requested Git commit")
    if used_trees != set(trees):
        raise Refused("profile runtime Git proof contains unused or unrelated tree objects")


def _ensure_initial_runtime_root(owner_uid: int) -> pathlib.Path:
    """Create only the fixed protected runtime parent for authenticated bootstrap."""
    if os.geteuid() != 0:
        raise Refused("initial profile runtime installation requires root")
    expected = pathlib.Path("/opt/little-mester/v3")
    if OWNER_RECORD.exists() or OWNER_RECORD.is_symlink():
        record = _read_owner_record()
        if record["uid"] != owner_uid or record["runtime_root"] != str(expected):
            raise Refused("preserving profile-control enrollment for a different owner or runtime root")
    _check_protected_ancestry(pathlib.Path("/opt"))
    current = pathlib.Path("/opt")
    for component in ("little-mester", "v3"):
        current /= component
        created = False
        try:
            os.mkdir(current, 0o755)
            created = True
        except FileExistsError:
            pass
        except OSError as error:
            raise Refused("fixed profile runtime parent could not be created") from error
        try:
            info = os.lstat(current)
        except OSError as error:
            raise Refused("fixed profile runtime parent is unavailable") from error
        if created:
            if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
                raise Refused("new fixed profile runtime parent is not a directory")
            os.chown(current, 0, 0, follow_symlinks=False)
            os.chmod(current, 0o755, follow_symlinks=False)
            info = os.lstat(current)
        if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o755):
            raise Refused("fixed profile runtime parent has unsafe identity or mode")
    _check_protected_ancestry(expected)
    return expected


def _install_runtime_archive(runtime_sha: str, archive_bytes: bytes,
                             git_proof_bytes: bytes, *,
                             bootstrap_runtime_root: pathlib.Path | None = None,
                             bootstrap_owner_uid: int | None = None) -> None:
    """Install committed runtime bytes as data; never execute candidate code as root."""
    if (not isinstance(runtime_sha, str)
            or re.fullmatch(r"[0-9a-f]{40}", runtime_sha) is None):
        raise Refused("profile runtime installer requires a full lowercase commit SHA")
    if (not isinstance(archive_bytes, bytes) or not archive_bytes
            or len(archive_bytes) > MAX_RUNTIME_ARCHIVE_BYTES):
        raise Refused("profile runtime archive is empty or exceeds its fixed bound")
    if (not isinstance(git_proof_bytes, bytes) or not git_proof_bytes
            or len(git_proof_bytes) > MAX_RUNTIME_GIT_PROOF_BYTES):
        raise Refused("profile runtime Git proof is empty or exceeds its fixed bound")
    if bootstrap_runtime_root is None:
        runtime_root = _runtime_root()
    else:
        if (bootstrap_runtime_root != pathlib.Path("/opt/little-mester/v3")
                or type(bootstrap_owner_uid) is not int or bootstrap_owner_uid <= 0):
            raise Refused("initial profile runtime installation selected an unsupported parent")
        runtime_root = _ensure_initial_runtime_root(bootstrap_owner_uid)
    _safe_root_dir(runtime_root, mode=0o755)
    root_fd = _open_directory_nofollow(runtime_root)
    sha_fd = None
    stage_root_fd = None
    stage_fd = None
    stage_name = None
    stage_identity = None
    staging_info = None
    try:
        # Existing immutable trees are read under a shared lease. This keeps
        # same-SHA reuse concurrent with profile readers while still excluding
        # replacement and pruning. A missing tree falls through to the
        # exclusive installation transaction below.
        reuse_fd = _take_sha_lock(runtime_sha, exclusive=False, create=True)
        try:
            try:
                current = os.stat(runtime_sha, dir_fd=root_fd, follow_symlinks=False)
            except FileNotFoundError:
                current = None
            if current is not None:
                if not stat.S_ISDIR(current.st_mode):
                    raise Refused("preserving an existing non-directory runtime path")
                _verify_existing_runtime_reuse(
                    runtime_sha, archive_bytes, git_proof_bytes,
                    runtime_root=runtime_root)
                print(f"Immutable runtime {runtime_sha} is already installed and verified.")
                return
        finally:
            os.close(reuse_fd)

        sha_fd = _take_sha_lock(runtime_sha, exclusive=True, create=True)
        try:
            current = os.stat(runtime_sha, dir_fd=root_fd, follow_symlinks=False)
        except FileNotFoundError:
            current = None
        if current is not None:
            if not stat.S_ISDIR(current.st_mode):
                raise Refused("preserving an existing non-directory runtime path")
            # Another installer may have won the missing-tree race while the
            # shared lease was released and this exclusive lease was acquired.
            # Revalidate its exact archive proof rather than staging over it.
            _verify_existing_runtime_reuse(
                runtime_sha, archive_bytes, git_proof_bytes,
                runtime_root=runtime_root)
            print(f"Immutable runtime {runtime_sha} is already installed and verified.")
            return

        try:
            staging_info = os.stat(".staging", dir_fd=root_fd, follow_symlinks=False)
        except FileNotFoundError:
            try:
                os.mkdir(".staging", 0o700, dir_fd=root_fd)
            except FileExistsError:
                pass
            os.fsync(root_fd)
            staging_info = os.stat(".staging", dir_fd=root_fd, follow_symlinks=False)
        if (not stat.S_ISDIR(staging_info.st_mode) or stat.S_ISLNK(staging_info.st_mode)
                or staging_info.st_uid != 0 or staging_info.st_gid != 0
                or stat.S_IMODE(staging_info.st_mode) != 0o700):
            raise Refused("profile runtime staging directory has unsafe metadata")
        stage_root_fd = os.open(".staging", os.O_RDONLY | os.O_DIRECTORY
                                | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root_fd)
        opened_staging = os.fstat(stage_root_fd)
        if (opened_staging.st_dev, opened_staging.st_ino) != (
                staging_info.st_dev, staging_info.st_ino):
            raise Refused("profile runtime staging directory changed while opening")
        stage_name = runtime_sha + "-" + secrets.token_hex(16)
        os.mkdir(stage_name, 0o755, dir_fd=stage_root_fd)
        stage_fd = os.open(stage_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                           | os.O_CLOEXEC, dir_fd=stage_root_fd)
        stage_info = os.fstat(stage_fd)
        stage_identity = (stage_info.st_dev, stage_info.st_ino)
        os.fchown(stage_fd, 0, 0)
        os.fchmod(stage_fd, 0o755)

        inventories = _runtime_install_inventory()
        allowed_directories = _all_runtime_inventory_directories(inventories)
        allowed_files = {
            path: mode for inventory in inventories.values()
            for path, mode in inventory.items()
        }
        allowed_paths = set(allowed_files)
        observed_files: dict[str, tuple[int, str, str]] = {}
        observed_directories: set[str] = set()
        total_size = 0
        archive_stream = io.BytesIO(archive_bytes)
        try:
            archive = tarfile.open(fileobj=archive_stream, mode="r:")
            members = archive.getmembers()
        except (tarfile.TarError, OSError) as error:
            raise Refused("profile runtime archive is malformed") from error
        if any(archive_bytes[archive_stream.tell():]):
            raise Refused("profile runtime archive has nonzero trailing data")
        if not members or len(members) > len(allowed_files) * 2:
            raise Refused("profile runtime archive has an invalid member count")
        for member in members:
            raw_name = member.name
            is_directory = member.isdir()
            # tarfile normalizes the single USTAR directory terminator before
            # exposing TarInfo.name; all other path normalization is rejected.
            name = raw_name
            path = pathlib.PurePosixPath(name)
            if (not name or not name.isascii() or "\\" in name or "\0" in name
                    or name.startswith("/") or str(path) != name or ".." in path.parts
                    or member.pax_headers
                    or (not is_directory and raw_name != name)):
                raise Refused("profile runtime archive contains a non-canonical path")
            if is_directory:
                if (name not in allowed_directories
                        or stat.S_IMODE(member.mode) != 0o755
                        or name in observed_directories or name in observed_files):
                    raise Refused("profile runtime archive contains an unexpected directory")
                observed_directories.add(name)
                continue
            expected_mode = allowed_files.get(name)
            expected_git_mode = 0o755 if expected_mode == 0o755 else 0o644
            if (name not in allowed_paths or not member.isfile()
                    or member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE)
                    or expected_mode is None or stat.S_IMODE(member.mode) != expected_git_mode
                    or member.size < 0 or member.size > 4 * 1024 * 1024
                    or name in observed_files or name in observed_directories):
                raise Refused("profile runtime archive contains an unexpected path, type, mode, or size")
            total_size += member.size
            if total_size > 16 * 1024 * 1024:
                raise Refused("profile runtime archive exceeds its fixed total-size bound")
            source = archive.extractfile(member)
            if source is None:
                raise Refused("profile runtime archive member could not be read")
            parent_fd = os.dup(stage_fd)
            try:
                for component in path.parts[:-1]:
                    try:
                        os.mkdir(component, 0o755, dir_fd=parent_fd)
                    except FileExistsError:
                        pass
                    child_fd = os.open(component, os.O_RDONLY | os.O_DIRECTORY
                                       | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)
                    os.fchown(child_fd, 0, 0)
                    os.fchmod(child_fd, 0o755)
                    os.close(parent_fd)
                    parent_fd = child_fd
                output_fd = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                                    | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                                    dir_fd=parent_fd)
                digest = hashlib.sha256()
                git_digest = hashlib.sha1(usedforsecurity=False)
                git_digest.update(b"blob " + str(member.size).encode("ascii") + b"\0")
                try:
                    remaining = member.size
                    while remaining:
                        block = source.read(min(65536, remaining))
                        if not block:
                            raise Refused("profile runtime archive member is truncated")
                        view = memoryview(block)
                        while view:
                            written = os.write(output_fd, view)
                            if written <= 0:
                                raise Refused("profile runtime archive extraction made no progress")
                            view = view[written:]
                        digest.update(block)
                        git_digest.update(block)
                        remaining -= len(block)
                    if source.read(1):
                        raise Refused("profile runtime archive member exceeds its declared size")
                    os.fchown(output_fd, 0, 0)
                    os.fchmod(output_fd, expected_mode)
                    os.fsync(output_fd)
                finally:
                    os.close(output_fd)
                observed_files[name] = (expected_mode, digest.hexdigest(),
                                        git_digest.hexdigest())
                os.fsync(parent_fd)
            finally:
                source.close()
                os.close(parent_fd)

        selected_inventory = None
        for inventory in inventories.values():
            if set(observed_files) == set(inventory):
                if observed_directories == _runtime_inventory_directories(inventory):
                    selected_inventory = inventory
                    break
        if selected_inventory is None:
            raise Refused("profile runtime archive does not contain one complete supported inventory")
        _verify_runtime_git_proof(runtime_sha, git_proof_bytes, observed_files)

        control_source = (stage_fd, "lib/vm/profile-control.py")
        source_fd = os.dup(stage_fd)
        try:
            for component in pathlib.PurePosixPath(control_source[1]).parts:
                child_fd = os.open(component, os.O_RDONLY | os.O_DIRECTORY
                                   | os.O_NOFOLLOW | os.O_CLOEXEC,
                                   dir_fd=source_fd) if component != "profile-control.py" else -1
                if child_fd >= 0:
                    os.close(source_fd)
                    source_fd = child_fd
            policy_fd = os.open("profile-control.py", os.O_RDONLY | os.O_NOFOLLOW
                                | os.O_CLOEXEC, dir_fd=source_fd)
            try:
                policy_info = os.fstat(policy_fd)
                if (not stat.S_ISREG(policy_info.st_mode) or policy_info.st_uid != 0
                        or stat.S_IMODE(policy_info.st_mode) != PROFILE_RUNTIME_FILES[
                            "lib/vm/profile-control.py"] or policy_info.st_size > 4 * 1024 * 1024):
                    raise Refused("candidate profile runtime policy file has unsafe metadata")
                chunks = bytearray()
                while block := os.read(policy_fd, min(65536, 4 * 1024 * 1024 + 1 - len(chunks))):
                    chunks.extend(block)
                source_bytes = bytes(chunks)
            finally:
                os.close(policy_fd)
        finally:
            os.close(source_fd)
        runtime_api = _runtime_source_constant(source_bytes, "PROFILE_RUNTIME_API")
        helper_min = _runtime_source_constant(source_bytes, "PROFILE_CONTROL_API_MIN")
        helper_max = _runtime_source_constant(source_bytes, "PROFILE_CONTROL_API_MAX")
        expected_runtime_api = _runtime_inventory_api(selected_inventory, inventories)
        if (runtime_api != expected_runtime_api or helper_min > helper_max
                or not helper_min <= PROFILE_CONTROL_API <= helper_max):
            raise Refused("candidate profile runtime API or helper range does not match its inventory")

        if current is not None:
            _runtime_manifest(runtime_sha, runtime_root=runtime_root)
            print(f"Immutable runtime {runtime_sha} is already installed and verified.")
            return

        manifest = {
            "schema_version": 1,
            "commit_sha": runtime_sha,
            "profile_runtime_api": runtime_api,
            "control_helper_api_min": helper_min,
            "control_helper_api_max": helper_max,
            "files": sorted(({
                "path": name,
                "git_mode": "100755" if mode == 0o755 else "100644",
                "sha256": digest,
            } for name, (mode, digest, _git_oid) in observed_files.items()),
                key=lambda row: row["path"]),
        }
        manifest_bytes = (json.dumps(manifest, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=True) + "\n").encode("ascii")
        manifest_fd = os.open("manifest.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL
                              | os.O_NOFOLLOW | os.O_CLOEXEC, 0o444, dir_fd=stage_fd)
        try:
            os.fchown(manifest_fd, 0, 0)
            os.fchmod(manifest_fd, 0o444)
            view = memoryview(manifest_bytes)
            while view:
                written = os.write(manifest_fd, view)
                if written <= 0:
                    raise Refused("profile runtime manifest write made no progress")
                view = view[written:]
            os.fsync(manifest_fd)
        finally:
            os.close(manifest_fd)
        os.fsync(stage_fd)
        os.close(stage_fd)
        stage_fd = None
        _rename_noreplace(stage_root_fd, stage_name, root_fd, runtime_sha)
        stage_name = None
        os.fsync(stage_root_fd)
        os.fsync(root_fd)
        _runtime_manifest(runtime_sha, runtime_root=runtime_root)
        print(f"Installed and verified immutable runtime {runtime_sha}.")
    finally:
        if stage_fd is not None:
            os.close(stage_fd)
            stage_fd = None
        if stage_name is not None and stage_root_fd is not None:
            try:
                staged = os.stat(stage_name, dir_fd=stage_root_fd, follow_symlinks=False)
                if (stat.S_ISDIR(staged.st_mode)
                        and (staged.st_dev, staged.st_ino) == stage_identity):
                    shutil.rmtree(runtime_root / ".staging" / stage_name)
            except FileNotFoundError:
                pass
        for fd in (stage_fd, stage_root_fd, sha_fd, root_fd):
            if fd is not None:
                os.close(fd)


def _runtime_allocated_bytes(runtime_sha: str) -> int:
    root = _runtime_root() / runtime_sha
    root_fd = _open_directory_nofollow(root)
    total = os.fstat(root_fd).st_blocks * 512

    def walk(directory_fd: int, prefix: str) -> None:
        nonlocal total
        for entry in os.listdir(directory_fd):
            relative = f"{prefix}/{entry}" if prefix else entry
            info = os.stat(entry, dir_fd=directory_fd, follow_symlinks=False)
            total += info.st_blocks * 512
            if stat.S_ISDIR(info.st_mode):
                child_fd = os.open(entry, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                                   | os.O_CLOEXEC, dir_fd=directory_fd)
                try:
                    opened = os.fstat(child_fd)
                    if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                        raise Refused("runtime directory changed during allocated-size scan")
                    walk(child_fd, relative)
                finally:
                    os.close(child_fd)
            elif stat.S_ISREG(info.st_mode):
                fd = os.open(entry, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                             dir_fd=directory_fd)
                try:
                    opened = os.fstat(fd)
                    if ((opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)
                            or opened.st_nlink != 1):
                        raise Refused("runtime file changed during allocated-size scan")
                finally:
                    os.close(fd)
            else:
                raise Refused("runtime contains a special file during allocated-size scan")

    try:
        walk(root_fd, "")
        return total
    finally:
        os.close(root_fd)


def _runtime_profile_unit_bindings(
        mappings: dict[str, dict]
) -> dict[str, "RuntimeProfileUnitBinding"]:
    """Bind exact generated unit names and commands to verified profile pins."""
    bindings: dict[str, RuntimeProfileUnitBinding] = {}
    if not mappings:
        return bindings
    core = _core()
    for name, expected_mapping in sorted(mappings.items()):
        try:
            mapping, instance = core.load_mapping(name, require_ready=False)
        except (core.Refused, OSError) as error:
            raise Refused("profile mapping changed while resolving runtime unit ownership") from error
        if (mapping != expected_mapping
                or instance.runtime_sha != mapping.get("runtime", {}).get("sha")):
            raise Refused("profile mapping changed while resolving runtime unit ownership")
        for role in PROFILE_UNIT_ROLES:
            unit = getattr(instance, f"{role}_unit")
            if (not isinstance(unit, str)
                    or re.fullmatch(
                        r"little-mester-vm-profile-[0-9a-f]{12}(?:-(?:proxy|workspace|metrics))?\.service",
                        unit) is None
                    or unit in bindings):
                raise Refused("profile catalog has ambiguous generated unit ownership")
            try:
                expected_text = _expected_unit_text(instance, role=role)
                commands = [line.removeprefix("ExecStart=")
                            for line in expected_text.decode("ascii").splitlines()
                            if line.startswith("ExecStart=")]
                if len(commands) != 1:
                    raise ValueError("renderer did not emit exactly one ExecStart")
                command = commands[0]
                # systemd removes its ExecStart command-prefix modifiers from
                # the effective argv reported by `systemctl show`.
                while command.startswith(("!", "+", "-", "@", ":")):
                    command = command[1:]
                expected_argv = tuple(shlex.split(command))
            except (KeyError, OSError, UnicodeError, ValueError, TypeError) as error:
                raise Refused("profile unit renderer has a malformed start command") from error
            expected_dropins: tuple[str, ...] = ()
            if role == "workspace":
                if _host_assigned_workspace(mapping):
                    _verify_workspace_dropin(
                        instance, _expected_workspace_dropin(instance))
                    expected_dropins = (str(instance.workspace_dropin),)
                elif not _guest_local_workspace(mapping):
                    _verify_workspace_dropin(instance, None)
            bindings[unit] = RuntimeProfileUnitBinding(
                instance.runtime_sha, expected_argv,
                PROFILE_UNIT_DIRECTORY / unit, expected_dropins, expected_text)
    return bindings


class RuntimeProfileUnitBinding(NamedTuple):
    runtime_sha: str
    argv: tuple[str, ...]
    fragment_path: pathlib.Path
    dropin_paths: tuple[str, ...]
    fragment_payload: bytes


def _systemd_execstart_record(value: str) -> tuple[str, tuple[str, ...]] | None:
    """Parse exactly one full systemd ExecCommand record, including its path."""
    raw = value.strip()
    records = re.findall(r"\{([^{}]*)\}", raw)
    if len(records) != 1 or re.sub(r"\{[^{}]*\}", "{}", raw) != "{}":
        return None
    path_values = []
    argv_values = []
    for field in records[0].split(";"):
        field = field.strip()
        if not field:
            continue
        if field.startswith("path="):
            path_values.append(field[len("path="):].strip())
        elif field.startswith("argv[]="):
            argv_values.append(field[len("argv[]="):].strip())
        elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", field) is None:
            return None
    if len(path_values) != 1 or len(argv_values) != 1 or not path_values[0]:
        return None
    try:
        argv = tuple(shlex.split(argv_values[0]))
    except ValueError:
        return None
    if not argv:
        return None
    return path_values[0], argv


def _runtime_active_unit_configuration(
        unit: str, binding: RuntimeProfileUnitBinding, *, listed_state: str | None = None
) -> bool:
    properties = (
        "LoadState", "ActiveState", "FragmentPath", "DropInPaths",
        "NeedDaemonReload", "ExecStart",
    )
    result = subprocess.run(
        ["/usr/bin/systemctl", "show", "--no-pager",
         *[f"--property={name}" for name in properties], unit],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True, timeout=10, check=False)
    if result.returncode:
        return False
    observed: dict[str, str] = {}
    for line in result.stdout.splitlines():
        key, separator, value = line.partition("=")
        if not separator or key not in properties or key in observed:
            return False
        observed[key] = value
    if set(observed) != set(properties):
        return False
    dropins = tuple(observed["DropInPaths"].split())
    active_state = observed["ActiveState"]
    if (active_state not in (
                "inactive", "failed", "active", "activating", "deactivating", "reloading")
            or (listed_state is not None and active_state != listed_state)
            or observed["LoadState"] != "loaded"
            or observed["FragmentPath"] != str(binding.fragment_path)
            or len(dropins) != len(set(dropins))
            or set(dropins) != set(binding.dropin_paths)
            or observed["NeedDaemonReload"] != "no"):
        return False
    command = _systemd_execstart_record(observed["ExecStart"])
    return command == (binding.argv[0], binding.argv)


def _runtime_systemd_evidence(
        runtime_sha: str, *,
        unit_bindings: dict[str, RuntimeProfileUnitBinding] | None = None
) -> tuple[str, str | None]:
    """Return busy/idle/unknown after attributing generated units to verified pins."""
    unit_root = PROFILE_UNIT_DIRECTORY
    if unit_bindings is None:
        try:
            unit_bindings = _runtime_profile_unit_bindings(_profile_catalog_mappings())
        except Refused:
            return "unknown", "profile unit ownership could not be verified"
    try:
        _check_protected_ancestry(unit_root)
        root_fd = os.open(unit_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                          | os.O_CLOEXEC)
    except (OSError, Refused):
        return "unknown", "profile systemd directory is unavailable"
    observed_units: dict[str, bytes] = {}
    try:
        root_info = os.fstat(root_fd)
        if (root_info.st_uid != 0 or root_info.st_gid != 0
                or stat.S_IMODE(root_info.st_mode) != 0o755):
            return "unknown", "profile systemd directory is unsafe"
        try:
            names = os.listdir(root_fd)
        except OSError:
            return "unknown", "profile systemd directory cannot be enumerated"
        for name in names:
            if re.fullmatch(
                    r"little-mester-vm-profile-[0-9a-f]{12}(?:-(?:proxy|workspace|metrics))?\.service",
                    name) is None:
                continue
            try:
                info = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
            except OSError:
                return "unknown", "profile unit changed during runtime liveness scan"
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                    or stat.S_IMODE(info.st_mode) != 0o644 or info.st_nlink != 1
                    or info.st_size > 65536):
                return "unknown", "profile unit has unsafe metadata"
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                             dir_fd=root_fd)
                try:
                    opened = os.fstat(fd)
                    if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                        return "unknown", "profile unit changed during runtime liveness scan"
                    payload = bytearray()
                    while block := os.read(fd, 8192):
                        payload.extend(block)
                        if len(payload) > 65536:
                            return "unknown", "profile unit exceeds the liveness scan bound"
                finally:
                    os.close(fd)
            except OSError:
                return "unknown", "profile unit cannot be read safely"
            binding = unit_bindings.get(name)
            if binding is None:
                return "unknown", "generated profile unit has no verified mapping"
            if payload != binding.fragment_payload:
                return "unknown", "generated profile unit differs from its verified renderer"
            observed_units[name] = bytes(payload)
    finally:
        os.close(root_fd)
    jobs = subprocess.run(
        ["/usr/bin/systemctl", "list-jobs", "--no-legend", "--no-pager"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True, timeout=10, check=False)
    if jobs.returncode:
        return "unknown", "systemd job state is unavailable"
    profile_unit_pattern = (
        r"little-mester-vm-profile-[0-9a-f]{12}(?:-(?:proxy|workspace|metrics))?\.service")
    pending_units: set[str] = set()
    for line in jobs.stdout.splitlines():
        for word in line.split():
            if re.fullmatch(profile_unit_pattern, word) is None:
                continue
            pending_units.add(word)
            binding = unit_bindings.get(word)
            if binding is None:
                return "unknown", "an unmapped generated profile unit has a pending job"
            if word not in observed_units:
                return "unknown", "a pending generated profile unit is unavailable"
    units = subprocess.run(
        ["/usr/bin/systemctl", "list-units", "--all", "--type=service",
         "--no-legend", "--no-pager"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True, timeout=10, check=False)
    if units.returncode:
        return "unknown", "loaded profile unit state is unavailable"
    active_units: dict[str, str] = {}
    for line in units.stdout.splitlines():
        columns = line.split()
        if not columns or re.fullmatch(profile_unit_pattern, columns[0]) is None:
            continue
        if len(columns) < 4:
            return "unknown", "generated profile unit state is malformed"
        if columns[2] not in ("active", "activating", "deactivating", "reloading"):
            continue
        active_units[columns[0]] = columns[2]
        binding = unit_bindings.get(columns[0])
        if binding is None:
            return "unknown", "an active generated profile unit has no verified mapping"
        if columns[0] not in observed_units:
            return "unknown", "an active generated profile unit is unavailable"
    for unit in sorted(set(active_units) | pending_units):
        binding = unit_bindings.get(unit)
        if binding is None or unit not in observed_units:
            return "unknown", "a live generated profile unit is unavailable"
        if not _runtime_active_unit_configuration(
                unit, binding, listed_state=active_units.get(unit)):
            return "unknown", "effective generated profile unit configuration differs from its verified mapping"
        if binding.runtime_sha == runtime_sha:
            if unit in pending_units:
                return "busy", "a generated profile unit for this runtime has a pending job"
            return "busy", "an active generated profile unit is pinned to this runtime"
    return "idle", None


def _runtime_inventory(*, include_identity: bool = False) -> dict:
    root = _runtime_root()
    try:
        root_fd = _open_directory_nofollow(root)
    except Refused:
        return {"catalog_state": "unknown/incomplete", "runtimes": [],
                "reason": "runtime root is unavailable"}
    root_info = os.fstat(root_fd)
    if (root_info.st_uid != 0 or root_info.st_gid != 0
            or stat.S_IMODE(root_info.st_mode) != 0o755):
        os.close(root_fd)
        return {"catalog_state": "unknown/incomplete", "runtimes": [],
                "reason": "runtime root has unsafe metadata"}
    try:
        catalog_fd = _take_existing_profile_catalog_lock()
        try:
            mappings = _profile_catalog_mappings()
            core = _core()
            pending_targets: dict[str, list[str]] = {}
            for profile_name, profile_mapping in mappings.items():
                if "state" not in profile_mapping:
                    continue
                profile_instance = core.instance_from_mapping(
                    profile_mapping, require_ready=False)
                pending = _read_profile_update_pending(profile_instance)
                if pending is None:
                    continue
                if pending["target_runtime_sha"] != profile_mapping["runtime"]["sha"]:
                    pending_targets.setdefault(pending["target_runtime_sha"], []).append(
                        profile_name)
        finally:
            if catalog_fd is not None:
                os.close(catalog_fd)
        catalog_state, catalog_error = "verified", None
    except Refused as error:
        mappings = {}
        catalog_state, catalog_error = "unknown/incomplete", str(error)
    try:
        unit_bindings = (_runtime_profile_unit_bindings(mappings)
                         if catalog_state == "verified" else {})
    except Refused as error:
        unit_bindings = {}
        catalog_state, catalog_error = "unknown/incomplete", str(error)
    references: dict[str, list[str]] = {}
    for name, mapping in mappings.items():
        references.setdefault(mapping["runtime"]["sha"], []).append(name)
    for sha, names in locals().get("pending_targets", {}).items():
        references.setdefault(sha, []).extend(names)
    rows: list[dict[str, Any]] = []
    try:
        names = sorted(os.listdir(root_fd))
    except OSError:
        names = []
        catalog_state, catalog_error = "unknown/incomplete", "runtime root cannot be enumerated"
    try:
        for name in names:
            row: dict[str, Any]
            reason: str | None = None
            sha_match = re.fullmatch(r"[0-9a-f]{40}", name)
            try:
                info = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
            except OSError:
                row = {"name": name, "reference_state": "unknown/incomplete",
                             "integrity": "unknown/incomplete", "liveness": "unknown",
                             "profiles": [], "allocated_bytes": None,
                             "reason": "runtime entry changed during scan"}
                if include_identity:
                    row["identity"] = None
                rows.append(row)
                continue
            if sha_match is None or not stat.S_ISDIR(info.st_mode):
                reason = ("reserved staging or quarantine entry is preserved"
                          if name == ".staging" or re.fullmatch(
                              r"\.gc-[0-9a-f]{40}-[0-9a-f]{32}", name)
                          else "unrecognized runtime-root entry is preserved")
                row = {"name": name, "reference_state": "unknown/incomplete",
                             "integrity": "unknown/incomplete", "liveness": "unknown",
                             "profiles": [], "allocated_bytes": None, "reason": reason}
                if include_identity:
                    row["identity"] = [info.st_dev, info.st_ino]
                rows.append(row)
                continue
            sha = name
            profiles = sorted(references.get(sha, []))
            reference_state = ("unknown/incomplete" if catalog_state != "verified"
                               else "referenced" if profiles else "unused")
            try:
                # Inventory is read-only; a lock absent after reboot remains
                # unknown here rather than being repaired by observation.
                sha_fd = _take_sha_lock(sha, exclusive=False, create=False)
            except Refused as error:
                lock_error = str(error)
                liveness = "busy" if lock_error.endswith("lock is busy") else "unknown"
                reason = ("runtime coordination lock is absent after reboot; inventory did not repair it"
                          if lock_error.endswith("lock is missing") else
                          "runtime is held by an active operation or service"
                          if liveness == "busy" else
                          "runtime coordination lock is unsafe or unavailable")
                row = {"sha": sha, "reference_state": reference_state,
                              "integrity": "unknown/incomplete", "liveness": liveness,
                              "profiles": profiles, "allocated_bytes": None,
                              "reason": reason}
                if include_identity:
                    row["identity"] = [info.st_dev, info.st_ino]
                rows.append(row)
                continue
            try:
                try:
                    liveness, reason = _runtime_systemd_evidence(
                        sha, unit_bindings=unit_bindings)
                except (OSError, subprocess.SubprocessError):
                    liveness, reason = "unknown", "systemd liveness query failed"
                try:
                    manifest_sha = _runtime_manifest(sha)
                    allocated = _runtime_allocated_bytes(sha)
                    integrity = "verified"
                except Refused:
                    manifest_sha = None
                    allocated = None
                    integrity = "unknown/incomplete"
                    runtime_dir_fd = os.open(sha, os.O_RDONLY | os.O_DIRECTORY
                                             | os.O_NOFOLLOW | os.O_CLOEXEC,
                                             dir_fd=root_fd)
                    try:
                        try:
                            os.stat("manifest.json", dir_fd=runtime_dir_fd,
                                    follow_symlinks=False)
                        except FileNotFoundError:
                            reference_state = ("unknown/legacy" if catalog_state == "verified"
                                               else "unknown/incomplete")
                            reason = reason or "runtime predates the verified manager manifest"
                        else:
                            reason = reason or "runtime manifest or file inventory is invalid"
                    finally:
                        os.close(runtime_dir_fd)
                if catalog_state != "verified":
                    integrity = "unknown/incomplete"
                    reason = catalog_error or "profile catalog could not be verified"
                row = {"sha": sha, "manifest_sha256": manifest_sha,
                             "reference_state": reference_state, "integrity": integrity,
                             "liveness": liveness, "profiles": profiles,
                             "allocated_bytes": allocated, "reason": reason}
                if include_identity:
                    row["identity"] = [info.st_dev, info.st_ino]
                rows.append(row)
            finally:
                os.close(sha_fd)
    finally:
        os.close(root_fd)
    rows.sort(key=lambda row: row.get("sha", row.get("name", "")))
    reclaimable = sum(row["allocated_bytes"] for row in rows
                      if row.get("reference_state") == "unused"
                      and row.get("integrity") == "verified"
                      and row.get("liveness") == "idle"
                      and isinstance(row.get("sha"), str))
    return {"catalog_state": catalog_state, "catalog_reason": catalog_error,
            "runtimes": rows, "reclaimable_bytes": reclaimable}


def _runtime_candidates_from_rows(inventory: dict) -> list[dict]:
    return sorted((row for row in inventory["runtimes"]
                   if row.get("reference_state") == "unused"
                   and row.get("integrity") == "verified"
                   and row.get("liveness") == "idle"
                   and isinstance(row.get("sha"), str)
                   and type(row.get("allocated_bytes")) is int
                   and isinstance(row.get("manifest_sha256"), str)),
                  key=lambda row: row["sha"])


def _runtime_prune_confirmation(candidates: list[dict]) -> str:
    """Bind a bounded confirmation token to the exact ordered prune snapshot."""
    plan = [[row["sha"], row["allocated_bytes"], row["manifest_sha256"], row["identity"]]
            for row in candidates]
    payload = json.dumps(plan, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    digest = hashlib.sha256(b"little-mester-runtime-prune-plan-v1\x00" + payload).hexdigest()
    return f"DELETE {digest}"


def _display_runtime_prune_plan(candidates: list[dict], tty_fd: int) -> str:
    lines = ["Eligible immutable runtimes:"]
    if not candidates:
        lines.append("  (none)")
    else:
        for row in candidates:
            lines.append(f"  {row['sha']}  {row['allocated_bytes']} bytes")
    total = sum(row["allocated_bytes"] for row in candidates)
    lines.append(f"Total reclaimable: {total} bytes")
    phrase = _runtime_prune_confirmation(candidates)
    lines.append(f"Type exactly to prune this candidate plan: {phrase}")
    payload = ("\n".join(lines) + "\n").encode("ascii")
    view = memoryview(payload)
    while view:
        written = os.write(tty_fd, view)
        if written <= 0:
            raise Refused("could not display the exact runtime prune confirmation")
        view = view[written:]
    return phrase


def _read_exact_tty_line(fd: int) -> str:
    payload = bytearray()
    while len(payload) <= 512:
        byte = os.read(fd, 1)
        if not byte:
            raise Refused("runtime prune confirmation terminal closed")
        if byte == b"\n":
            try:
                return payload.decode("ascii")
            except UnicodeError as error:
                raise Refused("runtime prune confirmation is not ASCII") from error
        payload.extend(byte)
    raise Refused("runtime prune confirmation exceeds its fixed bound")


def _runtime_prune_snapshot(references: dict[str, list[str]], *,
                            unit_bindings: dict[str, RuntimeProfileUnitBinding],
                            held: dict[str, tuple[int, dict[str, Any]]]
                            ) -> tuple[list[dict[str, Any]], int]:
    """Verify eligible trees under exclusive leases, establishing missing /run locks."""
    root = _runtime_root()
    root_fd = _open_directory_nofollow(root)
    try:
        root_info = os.fstat(root_fd)
        if (root_info.st_uid != 0 or root_info.st_gid != 0
                or stat.S_IMODE(root_info.st_mode) != 0o755):
            raise Refused("runtime root changed to an unsafe identity during pruning")
        rows: list[dict[str, Any]] = []
        for sha in sorted(os.listdir(root_fd)):
            if re.fullmatch(r"[0-9a-f]{40}", sha) is None or references.get(sha):
                continue
            try:
                info = os.stat(sha, dir_fd=root_fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if not stat.S_ISDIR(info.st_mode):
                continue
            existing_lease = held.get(sha)
            new_lease = existing_lease is None
            if existing_lease is None:
                try:
                    # Explicit prune is the one read/maintenance operation
                    # allowed to recreate volatile coordination after reboot.
                    sha_fd = _take_sha_lock(sha, exclusive=True, create=True)
                except Refused:
                    continue
            else:
                sha_fd = existing_lease[0]
            try:
                current_info = os.stat(sha, dir_fd=root_fd, follow_symlinks=False)
                identity = [current_info.st_dev, current_info.st_ino]
                if (not stat.S_ISDIR(current_info.st_mode)
                        or identity != [info.st_dev, info.st_ino]):
                    if existing_lease is not None:
                        raise Refused(f"runtime changed during prune revalidation ({sha})")
                    continue
                manifest_sha = _runtime_manifest(sha)
                allocated = _runtime_allocated_bytes(sha)
                liveness, _reason = _runtime_systemd_evidence(
                    sha, unit_bindings=unit_bindings)
                if liveness != "idle":
                    if existing_lease is not None:
                        raise Refused(f"runtime liveness changed during prune revalidation ({sha})")
                    continue
                row = {"sha": sha, "manifest_sha256": manifest_sha,
                       "allocated_bytes": allocated, "identity": identity}
                rows.append(row)
                held[sha] = (sha_fd, row)
                sha_fd = -1
            except (OSError, Refused):
                if existing_lease is not None:
                    raise
            finally:
                if new_lease and sha_fd >= 0:
                    os.close(sha_fd)
        rows.sort(key=lambda row: row["sha"])
        return rows, root_fd
    except BaseException:
        os.close(root_fd)
        raise


def _runtime_references(mappings: dict[str, dict]) -> dict[str, list[str]]:
    references: dict[str, list[str]] = {}
    core = _core()
    for name, mapping in mappings.items():
        references.setdefault(mapping["runtime"]["sha"], []).append(name)
        if not hasattr(core, "instance_from_mapping") or "state" not in mapping:
            continue
        instance = core.instance_from_mapping(mapping, require_ready=False)
        pending = _read_profile_update_pending(instance)
        if pending is None:
            continue
        references.setdefault(pending["source_runtime_sha"], []).append(
            f"{name}:pending-source")
        references.setdefault(pending["target_runtime_sha"], []).append(
            f"{name}:pending-target")
    return references


def _runtime_prune(caller_uid: int, maintenance_fd: int) -> None:
    _require_owner(caller_uid)
    held: dict[str, tuple[int, dict[str, Any]]] = {}
    quarantined: list[tuple[str, str, int, dict[str, Any]]] = []
    catalog_fd = None
    root_fd = None
    quarantine_committed = False
    try:
        catalog_fd = _take_existing_profile_catalog_lock(
            operation="runtime prune planning")
        if catalog_fd is None:
            raise Refused("runtime pruning refuses an absent profile catalog")
        mappings = _profile_catalog_mappings()
        unit_bindings = _runtime_profile_unit_bindings(mappings)
        candidates, root_fd = _runtime_prune_snapshot(
            _runtime_references(mappings), unit_bindings=unit_bindings, held=held)
        os.close(root_fd)
        root_fd = None
        os.close(catalog_fd)
        catalog_fd = None
        if not candidates:
            print("No verified, unused, idle runtime trees are eligible for pruning.")
            return
        try:
            tty_fd = os.open("/dev/tty", os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
        except OSError as error:
            raise Refused("runtime pruning requires an interactive controlling terminal") from error
        try:
            if not os.isatty(tty_fd):
                raise Refused("runtime pruning requires an interactive controlling terminal")
            expected_confirmation = _display_runtime_prune_plan(candidates, tty_fd)
            if _read_exact_tty_line(tty_fd) != expected_confirmation:
                raise Refused(
                    "runtime prune confirmation did not exactly match the displayed candidate set")
        finally:
            os.close(tty_fd)

        # The request already holds the shared maintenance lease. Keep it shared
        # so a running profile's unrelated shared lease does not block pruning;
        # exclusive per-SHA leases below serialize every tree being quarantined
        # against installs, profile pinning, inventory readers, and other prunes.
        catalog_fd = _take_existing_profile_catalog_lock(
            exclusive=True, operation="runtime prune revalidation")
        if catalog_fd is None:
            raise Refused("profile catalog disappeared during runtime prune revalidation")
        mappings = _profile_catalog_mappings()
        unit_bindings = _runtime_profile_unit_bindings(mappings)
        current, root_fd = _runtime_prune_snapshot(
            _runtime_references(mappings), unit_bindings=unit_bindings, held=held)
        expected = [(row["sha"], row["allocated_bytes"], row["manifest_sha256"],
                     row["identity"]) for row in candidates]
        observed = [(row["sha"], row["allocated_bytes"], row["manifest_sha256"],
                     row["identity"]) for row in current]
        if observed != expected:
            raise Refused(
                "runtime prune candidate set, size, identity, or manifest changed after confirmation")
        for row in current:
            sha = row["sha"]
            info = os.stat(sha, dir_fd=root_fd, follow_symlinks=False)
            if [info.st_dev, info.st_ino] != row["identity"]:
                raise Refused(f"runtime changed immediately before quarantine ({sha})")
            quarantine = f".gc-{sha}-{uuid.uuid4().hex}"
            _rename_noreplace(root_fd, sha, root_fd, quarantine)
            os.fsync(root_fd)
            quarantined.append((sha, quarantine, held[sha][0], row))
            del held[sha]
        quarantine_committed = True
    finally:
        if root_fd is not None:
            os.close(root_fd)
        if catalog_fd is not None:
            os.close(catalog_fd)
        for sha_fd, _row in held.values():
            os.close(sha_fd)
        if not quarantine_committed:
            for _sha, _quarantine, sha_fd, _row in quarantined:
                os.close(sha_fd)

    deleted: list[tuple[str, int]] = []
    for sha, quarantine, sha_fd, row in quarantined:
        try:
            _delete_quarantined_runtime(sha, quarantine, row["identity"])
            deleted.append((sha, row["allocated_bytes"]))
        finally:
            os.close(sha_fd)
    reclaimed = sum(size for _sha, size in deleted)
    print("Pruned runtimes: " + ", ".join(sha for sha, _size in deleted))
    print(f"Reclaimed allocated bytes: {reclaimed}")


def _delete_quarantined_runtime(runtime_sha: str, quarantine: str,
                                expected_identity: list[int]) -> None:
    root = _runtime_root()
    root_fd = _open_directory_nofollow(root)
    try:
        info = os.stat(quarantine, dir_fd=root_fd, follow_symlinks=False)
        if (not stat.S_ISDIR(info.st_mode)
                or [info.st_dev, info.st_ino] != expected_identity):
            raise Refused("quarantined runtime identity changed; preserving it")
        _runtime_manifest(runtime_sha, root=root / quarantine)
        allowed_files, allowed_directories = _runtime_deletion_inventory()
        tree_fd = os.open(quarantine, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                          | os.O_CLOEXEC, dir_fd=root_fd)
        try:
            opened = os.fstat(tree_fd)
            if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                raise Refused("quarantined runtime changed while opening; preserving it")
            _verify_runtime_deletion_tree(tree_fd, "", allowed_files, allowed_directories)
            _delete_runtime_tree_contents(tree_fd, "", allowed_files, allowed_directories)
        finally:
            os.close(tree_fd)
        os.rmdir(quarantine, dir_fd=root_fd)
        os.fsync(root_fd)
    finally:
        os.close(root_fd)


def _runtime_deletion_inventory() -> tuple[dict[str, int], set[str]]:
    """Allow exact current and historical runtime shapes only after manifest validation."""
    files: dict[str, int] = {}
    directories = set(PROFILE_RUNTIME_DIRECTORIES)
    for inventory in _runtime_install_inventory().values():
        for relative, mode in inventory.items():
            previous = files.setdefault(relative, mode)
            if previous != mode:
                raise Refused("runtime inventories disagree on a quarantined file mode")
            directories.update(
                str(parent) for parent in pathlib.PurePosixPath(relative).parents
                if str(parent) != ".")
    return files, directories


def _verify_runtime_deletion_tree(
        directory_fd: int, prefix: str, allowed_files: dict[str, int],
        allowed_directories: set[str]) -> None:
    """Validate every quarantined entry before the first unlink or rmdir."""
    for entry in os.listdir(directory_fd):
        relative = f"{prefix}/{entry}" if prefix else entry
        info = os.stat(entry, dir_fd=directory_fd, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode):
            if (relative not in allowed_directories or info.st_uid != 0 or info.st_gid != 0
                    or stat.S_IMODE(info.st_mode) != 0o755):
                raise Refused("quarantined runtime contains an unexpected directory; preserving remainder")
            child_fd = os.open(entry, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                               | os.O_CLOEXEC, dir_fd=directory_fd)
            try:
                opened = os.fstat(child_fd)
                if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                    raise Refused("quarantined runtime directory changed; preserving remainder")
                _verify_runtime_deletion_tree(
                    child_fd, relative, allowed_files, allowed_directories)
            finally:
                os.close(child_fd)
            continue
        expected_mode = 0o444 if relative == "manifest.json" else allowed_files.get(relative)
        if (expected_mode is None or not stat.S_ISREG(info.st_mode)
                or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != expected_mode or info.st_nlink != 1):
            raise Refused("quarantined runtime contains an unexpected file; preserving remainder")
        fd = os.open(entry, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory_fd)
        try:
            opened = os.fstat(fd)
            current = os.stat(entry, dir_fd=directory_fd, follow_symlinks=False)
            if ((opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)
                    or (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino)):
                raise Refused("quarantined runtime file changed during preflight")
        finally:
            os.close(fd)


def _delete_runtime_tree_contents(
        directory_fd: int, prefix: str, allowed_files: dict[str, int],
        allowed_directories: set[str]) -> None:
    for entry in os.listdir(directory_fd):
        relative = f"{prefix}/{entry}" if prefix else entry
        info = os.stat(entry, dir_fd=directory_fd, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode):
            if (relative not in allowed_directories or info.st_uid != 0
                    or info.st_gid != 0 or stat.S_IMODE(info.st_mode) != 0o755):
                raise Refused("quarantined runtime contains an unexpected directory; preserving remainder")
            child_fd = os.open(entry, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                               | os.O_CLOEXEC, dir_fd=directory_fd)
            try:
                opened = os.fstat(child_fd)
                if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                    raise Refused("quarantined runtime directory changed; preserving remainder")
                _delete_runtime_tree_contents(
                    child_fd, relative, allowed_files, allowed_directories)
            finally:
                os.close(child_fd)
            os.rmdir(entry, dir_fd=directory_fd)
            continue
        if relative == "manifest.json":
            expected_mode: int | None = 0o444
        else:
            expected_mode = allowed_files.get(relative)
        if (expected_mode is None or not stat.S_ISREG(info.st_mode)
                or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != expected_mode or info.st_nlink != 1):
            raise Refused("quarantined runtime contains an unexpected file; preserving remainder")
        fd = os.open(entry, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                     dir_fd=directory_fd)
        try:
            opened = os.fstat(fd)
            if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                raise Refused("quarantined runtime file changed; preserving remainder")
        finally:
            os.close(fd)
        os.unlink(entry, dir_fd=directory_fd)


def _expected_singleton_guard_bytes() -> bytes:
    return ("[Service]\n"
            f"ExecStartPre=+/usr/bin/python3 -I {FIXED_HELPER} singleton-start-guard\n"
            ).encode("ascii")


def _expected_control_manifest(helper_digest: str) -> dict:
    guard_digest = hashlib.sha256(_expected_singleton_guard_bytes()).hexdigest()
    return {
        "schema_version": 2,
        "helper_api": PROFILE_CONTROL_API,
        "helper": {"path": str(FIXED_HELPER), "sha256": helper_digest},
        "guards": {
            unit: {"path": str(path), "sha256": guard_digest}
            for unit, path in sorted(SINGLETON_GUARDS.items())
        },
    }


def _verify_committed_control_receipt(manifest: dict, manifest_bytes: bytes) -> None:
    receipt_id = manifest.get("receipt")
    if not isinstance(receipt_id, str) or re.fullmatch(r"[0-9a-f]{32}", receipt_id) is None:
        raise Refused("signed profile-control manifest has an invalid installation receipt")
    _check_protected_ancestry(CONTROL_JOURNAL_ROOT)
    try:
        root_info = os.lstat(CONTROL_JOURNAL_ROOT)
        receipt_path = CONTROL_JOURNAL_ROOT / f"{receipt_id}.json"
        receipt_info = os.lstat(receipt_path)
    except OSError as error:
        raise Refused("committed profile-control installation receipt is unavailable") from error
    if (not stat.S_ISDIR(root_info.st_mode) or stat.S_ISLNK(root_info.st_mode)
            or root_info.st_uid != 0 or root_info.st_gid != 0
            or stat.S_IMODE(root_info.st_mode) != 0o700
            or not stat.S_ISREG(receipt_info.st_mode) or stat.S_ISLNK(receipt_info.st_mode)
            or receipt_info.st_uid != 0 or receipt_info.st_gid != 0
            or stat.S_IMODE(receipt_info.st_mode) != 0o600
            or receipt_info.st_nlink != 1):
        raise Refused("committed profile-control installation receipt has unsafe metadata")
    try:
        raw = _read_bounded(receipt_path, uid=0, mode=0o600, limit=8 * 1024 * 1024)
        receipt = json.loads(raw, object_pairs_hook=_reject_duplicate_pairs)
    except (UnicodeError, json.JSONDecodeError, Refused) as error:
        raise Refused("committed profile-control installation receipt is malformed") from error
    canonical = (json.dumps(receipt, sort_keys=True, separators=(",", ":"),
                            ensure_ascii=True)).encode("ascii")
    if canonical != raw or type(receipt) is not dict or not isinstance(receipt.get("sha256"), str):
        raise Refused("committed profile-control installation receipt is not canonical")
    body = {key: value for key, value in receipt.items() if key != "sha256"}
    expected_seal = hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":"),
                   ensure_ascii=True).encode("ascii")).hexdigest()
    if (not secrets.compare_digest(receipt["sha256"], expected_seal)
            or set(body) != {"schema_version", "owner", "operation", "transaction_id",
                             "candidate_sha", "artifact_sha256", "bootstrap_state",
                             "phase", "targets"}
            or body.get("schema_version") != 1 or body.get("owner") != "profile-control"
            or body.get("operation") not in ("bootstrap", "update")
            or body.get("transaction_id") != receipt_id or body.get("phase") != "committed"
            or not isinstance(body.get("candidate_sha"), str)
            or re.fullmatch(r"[0-9a-f]{40}", body["candidate_sha"]) is None
            or not isinstance(body.get("artifact_sha256"), str)
            or re.fullmatch(r"[0-9a-f]{64}", body["artifact_sha256"]) is None
            or body.get("bootstrap_state") not in ("all-absent", "installed")
            or not isinstance(body.get("targets"), list)):
        raise Refused("profile-control installation receipt is not a committed signed update")
    rows = {}
    previous = None
    for row in body["targets"]:
        if (type(row) is not dict or set(row) != {"path", "prior", "candidate"}
                or not isinstance(row["path"], str)
                or (previous is not None and row["path"] <= previous)):
            raise Refused("profile-control receipt target inventory is malformed")
        previous = row["path"]
        candidate = row["candidate"]
        if (type(candidate) is not dict
                or set(candidate) != {"mode", "size", "sha256", "payload"}
                or type(candidate["mode"]) is not int
                or type(candidate["size"]) is not int or candidate["size"] < 0
                or not isinstance(candidate["sha256"], str)
                or re.fullmatch(r"[0-9a-f]{64}", candidate["sha256"]) is None
                or not isinstance(candidate["payload"], str)):
            raise Refused("profile-control receipt candidate is malformed")
        try:
            candidate_bytes = base64.b64decode(candidate["payload"], validate=True)
        except (ValueError, TypeError) as error:
            raise Refused("profile-control receipt candidate payload is malformed") from error
        if (len(candidate_bytes) != candidate["size"]
                or hashlib.sha256(candidate_bytes).hexdigest() != candidate["sha256"]):
            raise Refused("profile-control receipt candidate integrity failed")
        rows[row["path"]] = candidate
    control_assets = _control_asset_inventory()
    expected_paths = {str(path) for path in control_assets} | {str(CONTROL_MANIFEST)}
    if set(rows) != expected_paths:
        raise Refused("profile-control receipt differs from the fixed protected-asset inventory")
    manifest_candidate = rows[str(CONTROL_MANIFEST)]
    if base64.b64decode(manifest_candidate["payload"], validate=True) != manifest_bytes:
        raise Refused("installed profile-control manifest is not the receipt's committed candidate")
    expected_assets = {
        path: {"mode": candidate["mode"], "size": candidate["size"],
               "sha256": candidate["sha256"]}
        for path, candidate in rows.items() if path != str(CONTROL_MANIFEST)
    }
    if manifest.get("assets") != expected_assets:
        raise Refused("profile-control manifest asset inventory differs from its receipt")


def _verify_control_manifest(*, required: bool) -> dict | None:
    control_assets = _control_asset_inventory()
    try:
        info = os.lstat(CONTROL_MANIFEST)
    except FileNotFoundError:
        present = [str(path) for path in SINGLETON_GUARDS.values()
                   if path.exists() or path.is_symlink()]
        if required or present:
            raise Refused("signed singleton guard manifest is missing or incomplete")
        return None
    except OSError as error:
        raise Refused("signed singleton guard manifest cannot be inspected") from error
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode) != 0o644
            or info.st_nlink != 1 or info.st_size > 16384):
        raise Refused("signed singleton guard manifest has unsafe metadata")
    _check_protected_ancestry(CONTROL_MANIFEST.parent)
    raw = _read_bounded(CONTROL_MANIFEST, uid=0, mode=0o644, limit=16384)
    try:
        manifest = json.loads(raw, object_pairs_hook=_reject_duplicate_pairs)
    except (UnicodeError, json.JSONDecodeError, Refused) as error:
        raise Refused("signed singleton guard manifest is malformed") from error
    if (type(manifest) is not dict
            or set(manifest) != {"schema_version", "helper_api", "helper", "guards",
                                 "assets", "receipt"}
            or type(manifest.get("schema_version")) is not int
            or manifest["schema_version"] != 2
            or type(manifest.get("helper_api")) is not int
            or manifest["helper_api"] != PROFILE_CONTROL_API):
        raise Refused("signed singleton guard manifest has an unsupported API")
    helper = manifest.get("helper")
    if (type(helper) is not dict or set(helper) != {"path", "sha256"}
            or helper["path"] != str(FIXED_HELPER)
            or not isinstance(helper["sha256"], str)
            or re.fullmatch(r"[0-9a-f]{64}", helper["sha256"]) is None):
        raise Refused("signed singleton guard manifest has invalid helper identity")
    helper_info = _require_regular(
        FIXED_HELPER, uid=0, gid=0, mode=0o755, digest=helper["sha256"])
    if helper_info.st_nlink != 1:
        raise Refused("signed singleton helper has unsafe link count")
    expected = _expected_control_manifest(helper["sha256"])
    mismatched = [key for key, value in expected.items() if manifest.get(key) != value]
    if mismatched:
        raise Refused("signed profile-control manifest differs from the fixed artifact")
    assets = manifest.get("assets")
    if (type(assets) is not dict
            or set(assets) != {str(path) for path in control_assets}):
        raise Refused("signed profile-control manifest has an incomplete asset inventory")
    for path, mode in control_assets.items():
        identity = assets[str(path)]
        if (type(identity) is not dict or set(identity) != {"mode", "size", "sha256"}
                or identity.get("mode") != mode or type(identity.get("size")) is not int
                or identity["size"] < 0 or not isinstance(identity.get("sha256"), str)
                or re.fullmatch(r"[0-9a-f]{64}", identity["sha256"]) is None):
            raise Refused("signed profile-control manifest contains a malformed asset identity")
        _check_protected_ancestry(path.parent)
        asset_info = _require_regular(path, uid=0, gid=0, mode=mode,
                                      digest=identity["sha256"])
        if asset_info.st_nlink != 1 or asset_info.st_size != identity["size"]:
            raise Refused(f"signed profile-control asset metadata differs from its manifest ({path.name})")
    _verify_committed_control_receipt(manifest, raw)
    for unit, path in SINGLETON_GUARDS.items():
        _check_protected_ancestry(path.parent)
        _require_regular(path, uid=0, gid=0, mode=0o644,
                         digest=manifest["guards"][unit]["sha256"])
        if path.read_bytes() != _expected_singleton_guard_bytes():
            raise Refused(f"singleton start guard bytes differ from the signed manifest ({unit})")
    return manifest


def _instance(name: str, owner_uid: int, runtime_sha: str, *, vm_uid: int = 1,
              vm_gid: int = 1, proxy_uid: int = 2, proxy_gid: int = 2,
              workspace_uid: int = 3, workspace_gid: int = 3,
              ssh_port: int = 22223,
              workspace_mode: str = "host-assigned",
              workspace_path: str | None = None, workspace_device: int | None = None,
              workspace_inode: int | None = None,
              workspace_mount_id: int | None = None):
    core = _core()
    policy = core._instance_policy()
    return policy.Instance.profile(
        name=name, owner_uid=owner_uid, runtime_sha=runtime_sha,
        vm_uid=vm_uid, vm_gid=vm_gid, proxy_uid=proxy_uid, proxy_gid=proxy_gid,
        workspace_uid=workspace_uid, workspace_gid=workspace_gid,
        base_source_sha256=core._approved_base_digest(),
        base_manifest_sha256=PROFILE_BASE_MANIFEST, ssh_port=ssh_port,
        cpus=2, memory_mib=4096, workspace_path=workspace_path,
        workspace_device=workspace_device, workspace_inode=workspace_inode,
        workspace_mount_id=workspace_mount_id, workspace_mode=workspace_mode)


def _system_account_absent(name: str) -> None:
    try:
        pwd.getpwnam(name)
    except KeyError:
        pass
    else:
        raise Refused(f"preserving pre-existing profile account: {name}")
    try:
        grp.getgrnam(name)
    except KeyError:
        return
    raise Refused(f"preserving pre-existing profile group: {name}")


def _profile_account_marker(owner_uid: int, profile: str, role: str) -> str:
    if type(owner_uid) is not int or owner_uid <= 0 or role not in ("vm", "proxy", "workspace"):
        raise Refused("profile account identity is invalid")
    return f"little-mester-vm-profile-v1/{owner_uid}/{profile}/{role}"


def _verify_profile_account_identity(name: str, uid: int, gid: int,
                                     home: str, marker: str, *,
                                     allow_blank_marker: bool = False
                                     ) -> tuple[pwd.struct_passwd, grp.struct_group]:
    """Require the complete private service-account identity from NSS."""
    try:
        user = pwd.getpwnam(name)
    except (KeyError, OSError) as error:
        raise Refused("profile service account identity is unavailable from NSS") from error
    if user.pw_gecos != marker and not (allow_blank_marker and user.pw_gecos == ""):
        raise Refused("profile service account marker is foreign")
    try:
        uid_user = pwd.getpwuid(uid)
        group = grp.getgrnam(name)
        gid_group = grp.getgrgid(gid)
        primary_users = [item.pw_name for item in pwd.getpwall() if item.pw_gid == gid]
        uid_users = [item.pw_name for item in pwd.getpwall() if item.pw_uid == uid]
        groups = grp.getgrall()
        gids = os.getgrouplist(user.pw_name, user.pw_gid)
    except (KeyError, OSError) as error:
        raise Refused("profile service account identity is unavailable from NSS") from error
    if (user.pw_name != name or user.pw_uid != uid or uid_user.pw_name != name
            or user.pw_gid != gid or group.gr_name != name or group.gr_gid != gid
            or gid_group.gr_name != name or not 1 <= uid < 1000 or not 1 <= gid < 1000
            or user.pw_shell != "/usr/sbin/nologin" or user.pw_dir != home):
        raise Refused("profile service account differs from its protected identity")
    if (primary_users != [name] or uid_users != [name] or group.gr_mem
            or not isinstance(gids, list) or any(type(value) is not int for value in gids)
            or set(gids) != {gid}
            or any(name in item.gr_mem and item.gr_name != name for item in groups)):
        raise Refused("profile service account has foreign primary or supplementary group use")
    return user, group


def _create_account(name: str, home: pathlib.Path, *, marker: str) -> tuple[int, int]:
    _system_account_absent(name)
    subprocess.run(["/usr/sbin/groupadd", "--system", name], stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   timeout=20, check=True)
    group = grp.getgrnam(name)
    subprocess.run(["/usr/sbin/useradd", "--system", "--no-create-home",
                    "--no-log-init", "--home-dir", str(home),
                    "--shell", "/usr/sbin/nologin", "--comment", marker,
                    "--gid", name, name],
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=20, check=True)
    user, verified_group = _verify_profile_account_identity(
        name, pwd.getpwnam(name).pw_uid, group.gr_gid, str(home), marker)
    if verified_group.gr_gid != group.gr_gid:
        raise Refused("generated profile service group changed during account creation")
    return user.pw_uid, group.gr_gid


def _ensure_profile_catalog() -> None:
    for root in (MAPPING_ROOT, STATE_ROOT):
        if root.exists() or root.is_symlink():
            _safe_root_dir(root, mode=0o700 if root == MAPPING_ROOT else 0o711)
        else:
            _mkdir(root, mode=0o700 if root == MAPPING_ROOT else 0o711)


def _profile_catalog_mappings() -> dict[str, dict]:
    """Read every existing profile mapping; never ignore unknown catalog objects."""
    if not MAPPING_ROOT.exists() and not MAPPING_ROOT.is_symlink():
        _check_protected_ancestry(MAPPING_ROOT.parent)
        return {}
    _safe_root_dir(MAPPING_ROOT, mode=0o700)
    core = _core()
    policy = core._instance_policy()
    mappings: dict[str, dict] = {}
    try:
        names = sorted(os.listdir(MAPPING_ROOT))
    except OSError as error:
        raise Refused("could not safely inspect the named profile catalog") from error
    used_ports: set[int] = set()
    for name in names:
        if not policy.PROFILE_NAME.fullmatch(name) or name in policy.RESERVED_NAMES:
            raise Refused("profile catalog contains an unknown or reserved entry")
        directory = MAPPING_ROOT / name
        _safe_root_dir(directory, mode=0o700)
        try:
            contents = os.listdir(directory)
        except OSError as error:
            raise Refused("could not inspect a protected profile catalog entry") from error
        # An empty root-owned directory is an in-progress install name reservation.
        # It consumes no resources yet; any other incomplete entry fails closed.
        if not contents:
            continue
        if contents == ["install.lock"]:
            _verify_profile_install_lock(directory / "install.lock")
            continue
        if contents != ["profile.json"]:
            raise Refused("profile catalog entry contains unknown files")
        try:
            mapping, _instance = core.load_mapping(name, require_ready=False)
        except (core.Refused, OSError) as error:
            raise Refused("profile catalog contains invalid protected metadata") from error
        port = mapping["resources"]["ssh_port"]
        if port in used_ports:
            raise Refused("profile catalog contains colliding endpoint allocations")
        used_ports.add(port)
        mappings[name] = mapping
    return mappings


def _verify_profile_install_lock(path: pathlib.Path) -> os.stat_result:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise Refused("profile install reservation lock is unavailable") from error
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or info.st_size != 0):
            raise Refused("profile install reservation lock has unsafe metadata")
        return info
    finally:
        os.close(fd)


def _open_profile_install_lock(directory: pathlib.Path, *, create: bool) -> int:
    path = directory / "install.lock"
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(path, flags | os.O_CREAT | os.O_EXCL, 0o600) if create else os.open(path, flags)
    except OSError as error:
        raise Refused("profile install reservation lock is unavailable") from error
    try:
        info = os.fstat(fd)
        if create:
            os.fchown(fd, 0, 0)
            os.fchmod(fd, 0o600)
            os.fsync(fd)
            directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY
                                   | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
            info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or info.st_size != 0):
            raise Refused("profile install reservation lock has unsafe metadata")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise Refused("profile installation is already in progress") from error
        return fd
    except BaseException:
        os.close(fd)
        raise


def _take_profile_operation_lock(name: str) -> int:
    """Serialize owner lifecycle mutations on the protected profile directory inode."""
    policy = _core()._instance_policy()
    if (not isinstance(name, str) or not policy.PROFILE_NAME.fullmatch(name)
            or name in policy.RESERVED_NAMES):
        raise Refused("profile selector is outside its allowed grammar")
    path = MAPPING_ROOT / name
    _safe_root_dir(path, mode=0o700)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise Refused("profile operation lock directory is unavailable") from error
    try:
        info = os.fstat(fd)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise Refused("profile operation lock directory has unsafe metadata")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise Refused("named profile is busy with another lifecycle operation") from error
        return fd
    except BaseException:
        os.close(fd)
        raise


def _take_existing_profile_operation_lock(name: str) -> int:
    """Lock an existing profile directory without creating or repairing it."""
    policy = _core()._instance_policy()
    if (not isinstance(name, str) or not policy.PROFILE_NAME.fullmatch(name)
            or name in policy.RESERVED_NAMES):
        raise Refused("profile selector is outside its allowed grammar")
    path = MAPPING_ROOT / name
    _check_protected_ancestry(path.parent)
    _safe_root_dir(path, mode=0o700)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise Refused("existing profile verification lock directory is unavailable") from error
    try:
        info = os.fstat(fd)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise Refused("existing profile verification directory has unsafe metadata")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise Refused("named profile is busy with another lifecycle operation") from error
        return fd
    except BaseException:
        os.close(fd)
        raise


def _take_profile_catalog_lock(*, exclusive: bool, operation: str) -> int:
    _ensure_profile_catalog()
    try:
        fd = os.open(MAPPING_ROOT, os.O_RDONLY | os.O_DIRECTORY
                     | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise Refused("profile catalog lock directory is unavailable") from error
    try:
        _safe_root_dir(MAPPING_ROOT, mode=0o700)
        mode = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
        try:
            fcntl.flock(fd, mode | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise Refused(f"profile catalog is busy during {operation}") from error
        return fd
    except BaseException:
        os.close(fd)
        raise


def _take_existing_profile_catalog_lock(*, exclusive: bool = False,
                                        operation: str = "read-only profile catalog access"
                                        ) -> int | None:
    """Lock an existing catalog inode without creating persistent catalog state."""
    _check_protected_ancestry(MAPPING_ROOT.parent)
    if not MAPPING_ROOT.exists() and not MAPPING_ROOT.is_symlink():
        return None
    _safe_root_dir(MAPPING_ROOT, mode=0o700)
    try:
        fd = os.open(MAPPING_ROOT, os.O_RDONLY | os.O_DIRECTORY
                     | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise Refused("profile catalog lock directory is unavailable") from error
    try:
        try:
            mode = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
            fcntl.flock(fd, mode | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise Refused(f"profile catalog is busy during {operation}") from error
        return fd
    except BaseException:
        os.close(fd)
        raise


def _remove_profile_install_lock(name: str, lock_fd: int) -> None:
    directory_fd = os.open(MAPPING_ROOT / name,
                           os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        lock_info = os.fstat(lock_fd)
        current = os.stat("install.lock", dir_fd=directory_fd, follow_symlinks=False)
        if ((lock_info.st_dev, lock_info.st_ino) != (current.st_dev, current.st_ino)
                or not stat.S_ISREG(current.st_mode) or current.st_uid != 0
                or current.st_gid != 0 or stat.S_IMODE(current.st_mode) != 0o600
                or current.st_nlink != 1):
            raise Refused("profile install reservation changed before mapping publication")
        os.unlink("install.lock", dir_fd=directory_fd)
        os.fsync(directory_fd)
    except OSError as error:
        raise Refused("profile install reservation could not be retired") from error
    finally:
        os.close(directory_fd)


def _reserve_profile_port_block(used_ports: set[int]) -> tuple[int, list[socket.socket]]:
    """Reserve one free loopback SSH/proxy/metrics block until its mapping is published."""
    for ssh_port in range(22223, 23221, 3):
        if ssh_port in used_ports:
            continue
        reservations: list[socket.socket] = []
        try:
            for port in (ssh_port, ssh_port + 1, ssh_port + 2):
                listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    listener.bind(("127.0.0.1", port))
                except OSError:
                    listener.close()
                    raise
                reservations.append(listener)
        except OSError:
            for listener in reservations:
                listener.close()
            continue
        return ssh_port, reservations
    raise Refused("no free named-profile loopback endpoint block is available")


def _reserve_profile_install(
        name: str, owner_uid: int, *, workspace_mode: str | None = None,
        runtime_api: int | None = None
        ) -> tuple[int | None, list[socket.socket], dict | None, int | None]:
    """Serialize the catalog snapshot and reserve a name and endpoint block."""
    policy = _core()._instance_policy()
    if not policy.PROFILE_NAME.fullmatch(name) or name in policy.RESERVED_NAMES:
        raise Refused("profile selector is outside its allowed grammar")
    _ensure_profile_catalog()
    try:
        lock_fd = os.open(MAPPING_ROOT, os.O_RDONLY | os.O_DIRECTORY
                          | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise Refused("profile catalog lock directory is unavailable") from error
    try:
        _safe_root_dir(MAPPING_ROOT, mode=0o700)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise Refused("profile catalog is busy with another install") from error
        mappings = _profile_catalog_mappings()
        if name in mappings:
            return None, [], mappings[name], None
        if runtime_api is not None:
            effective_workspace_mode = workspace_mode or "host-assigned"
            if (effective_workspace_mode == "guest-local"
                    and not _runtime_supports_guest_local(runtime_api)):
                raise Refused(
                    "guest-local install requires a runtime with guest-local session and QEMU support")
            if effective_workspace_mode == "host-assigned":
                _verify_profile_virtiofs_root()
        name_path = MAPPING_ROOT / name
        reservation_exists = name_path.exists() or name_path.is_symlink()
        if reservation_exists:
            _safe_root_dir(name_path, mode=0o700)
            try:
                contents = os.listdir(name_path)
                if contents not in ([], ["install.lock"]):
                    raise Refused("preserving an incomplete profile name reservation")
            except OSError as error:
                raise Refused("could not inspect an incomplete profile name reservation") from error
            install_lock_fd = _open_profile_install_lock(
                name_path, create=not contents)
            try:
                provisional = _instance(name, owner_uid, "0" * 40)
                _system_account_absent(provisional.vm_user)
                _system_account_absent(provisional.proxy_user)
                _system_account_absent(provisional.workspace_user)
                if provisional.state_root.exists() or provisional.state_root.is_symlink():
                    raise Refused("preserving incomplete profile state from an interrupted install")
            except BaseException:
                os.close(install_lock_fd)
                raise
        else:
            _mkdir(name_path, mode=0o700)
            install_lock_fd = _open_profile_install_lock(name_path, create=True)
        try:
            ssh_port, reservations = _reserve_profile_port_block(
                {mapping["resources"]["ssh_port"] for mapping in mappings.values()})
            return ssh_port, reservations, None, install_lock_fd
        except BaseException:
            os.close(install_lock_fd)
            raise
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)


def _ensure_base(instance, provision) -> dict[str, int | str]:
    base_path = instance.base_path
    assert base_path is not None
    base_dir = base_path.parent
    bases_root = base_dir.parent
    if not bases_root.exists():
        _mkdir(bases_root, mode=0o755)
    else:
        _safe_root_dir(bases_root, mode=0o755)
    if not base_dir.exists():
        _mkdir(base_dir, mode=0o755)
    else:
        _safe_root_dir(base_dir, mode=0o755)
    if base_path.exists() or base_path.is_symlink():
        fd = os.open(base_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            return provision.verify_approved_profile_base_fd(
                fd, expected_path=str(base_path), qemu_img="/usr/bin/qemu-img")
        finally:
            os.close(fd)

    partial = base_dir / "base-image.part"
    try:
        part_fd = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                          0o600)
    except OSError as error:
        raise Refused("preserving pre-existing approved-base download evidence") from error
    try:
        result = subprocess.run(
            ["/usr/bin/curl", "-q", "--fail", "--location", "--silent", "--show-error",
             "--max-time", "300", "--retry", "2", provision.IMAGE_URL],
            stdin=subprocess.DEVNULL, stdout=part_fd, stderr=subprocess.DEVNULL,
            timeout=310, check=False)
        os.fsync(part_fd)
        if result.returncode:
            raise Refused("approved Resolute base download failed; partial evidence retained")
    finally:
        os.close(part_fd)
    verify_fd = os.open(partial, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(verify_fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or _sha256_fd(verify_fd) != provision.IMAGE_SHA256):
            raise Refused("approved Resolute base download has an unsafe identity or digest")
        result = subprocess.run(
            ["/usr/bin/qemu-img", "info", "--output=json", "-f", "qcow2", str(partial)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=30, check=False)
        if result.returncode:
            raise Refused("qemu-img could not verify the approved Resolute base")
        try:
            provision.validate_profile_base_info(json.loads(result.stdout))
        except (UnicodeError, json.JSONDecodeError, TypeError) as error:
            raise Refused("approved Resolute base metadata is malformed") from error
        os.fchmod(verify_fd, 0o444)
        os.fchown(verify_fd, 0, 0)
        os.fsync(verify_fd)
        os.link(partial, base_path, follow_symlinks=False)
        os.unlink(partial)
        dir_fd = os.open(base_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        os.close(verify_fd)
    final_fd = os.open(base_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        return provision.verify_approved_profile_base_fd(
            final_fd, expected_path=str(base_path), qemu_img="/usr/bin/qemu-img")
    finally:
        os.close(final_fd)


def _generate_key(path: pathlib.Path, *, uid: int, gid: int, label: str) -> None:
    if path.exists() or path.is_symlink() or pathlib.Path(str(path) + ".pub").exists():
        raise Refused(f"preserving pre-existing profile key evidence: {path.name}")
    result = subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                             "-C", label, "-f", str(path)],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=20, check=False)
    if result.returncode:
        raise Refused("profile SSH identity generation failed; evidence retained")
    os.chown(path, uid, gid, follow_symlinks=False)
    os.chmod(path, 0o600, follow_symlinks=False)
    os.chown(pathlib.Path(str(path) + ".pub"), uid, gid, follow_symlinks=False)
    os.chmod(pathlib.Path(str(path) + ".pub"), 0o644, follow_symlinks=False)
    _require_regular(path, uid=uid, gid=gid, mode=0o600)
    _require_regular(pathlib.Path(str(path) + ".pub"), uid=uid, gid=gid, mode=0o644)


def _seed_profile(instance, *, owner_uid: int, workspace_mode: str = "host-assigned") -> None:
    vm = pwd.getpwnam(instance.vm_user)
    host_private = instance.host_key.read_text(encoding="ascii")
    host_public_path = pathlib.Path(str(instance.host_key) + ".pub")
    host_public = host_public_path.read_text(encoding="ascii").strip()
    client_public = pathlib.Path(str(instance.control_key) + ".pub").read_text(encoding="ascii").strip()
    if not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]+(?: [A-Za-z0-9_.-]+)?", host_public):
        raise Refused("generated profile host public key is malformed")
    if not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]+(?: [A-Za-z0-9_.-]+)?", client_public):
        raise Refused("generated profile client public key is malformed")
    if any(character in host_private for character in ("\0", "\r")):
        raise Refused("generated profile host private key is malformed")
    bootstrap = _load_module(
        f"profile_guest_bootstrap_{instance.runtime_sha}",
        _lib_path("guest-bootstrap.py", instance))
    contract = _load_module(
        f"profile_parent_session_contract_{instance.runtime_sha}",
        _lib_path("parent-session-contract.py", instance))
    hostname = f"little-mester-profile-{instance.name}-vm"
    if workspace_mode not in ("host-assigned", "guest-local"):
        raise Refused("profile workspace mode is unsupported")
    user_data = bootstrap.build_foundation(
        name=hostname, uid=1000,
        ssh_key=client_public,
        workspace="disk" if workspace_mode == "guest-local" else "virtiofs",
        helper="/usr/local/libexec/lm-guest-user-dirs.py")
    session_options = {}
    if (_runtime_manifest_api(instance.runtime_sha)
            >= PROFILE_METRICS_PLUGIN_RUNTIME_API):
        session_options["include_metrics_plugin"] = True
    contract.add_protected_session(
        user_data, host_private=host_private, host_public=host_public,
        control_public=client_public,
        workspace_path=(contract.DEFAULT_WORKSPACE if workspace_mode == "guest-local"
                        else contract.SYSTEM_WORKSPACE),
        **session_options)
    user_data_bytes = b"#cloud-config\n" + json.dumps(
        user_data, separators=(",", ":"), ensure_ascii=True).encode("ascii") + b"\n"
    meta_data = (f"instance-id: little-mester-profile-{instance.name}\n"
                 f"local-hostname: {hostname}\n").encode("ascii")
    user_data_path = instance.vm_state / "user-data"
    meta_data_path = instance.vm_state / "meta-data"
    seed_part = instance.vm_state / "seed.iso.part"
    for path in (user_data_path, meta_data_path, seed_part, instance.seed):
        if path.exists() or path.is_symlink():
            raise Refused(f"preserving pre-existing profile seed evidence: {path.name}")
    user_data_path.write_bytes(user_data_bytes)
    meta_data_path.write_bytes(meta_data)
    for path in (user_data_path, meta_data_path):
        os.chown(path, vm.pw_uid, vm.pw_gid, follow_symlinks=False)
        os.chmod(path, 0o600, follow_symlinks=False)
    result = subprocess.run(
        ["/usr/bin/genisoimage", "-quiet", "-rock", "-joliet", "-output", str(seed_part),
         "-V", "cidata", str(user_data_path), str(meta_data_path)],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        timeout=60, check=False)
    if result.returncode:
        raise Refused("profile cloud-init seed creation failed; evidence retained")
    os.chown(seed_part, vm.pw_uid, vm.pw_gid, follow_symlinks=False)
    os.chmod(seed_part, 0o600, follow_symlinks=False)
    os.link(seed_part, instance.seed, follow_symlinks=False)
    os.unlink(seed_part)
    user_data_path.unlink()
    meta_data_path.unlink()
    dir_fd = os.open(instance.vm_state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
    _require_regular(instance.seed, uid=vm.pw_uid, gid=vm.pw_gid, mode=0o600)


def _write_units(instance) -> None:
    unit_root = PROFILE_UNIT_DIRECTORY
    for role, unit in (("vm", instance.vm_unit), ("proxy", instance.proxy_unit),
                       ("workspace", instance.workspace_unit),
                       ("metrics", instance.metrics_unit)):
        payload = _expected_unit_text(instance, role=role)
        path = unit_root / unit
        if path.exists() or path.is_symlink():
            raise Refused(f"preserving pre-existing profile unit: {unit}")
        _write_new_root_file(path, payload, 0o644)
    subprocess.run(["/usr/bin/systemctl", "daemon-reload"], stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   timeout=30, check=True)
    for role, unit in (("vm", instance.vm_unit), ("proxy", instance.proxy_unit),
                       ("workspace", instance.workspace_unit),
                       ("metrics", instance.metrics_unit)):
        _verify_unit_bytes(unit, _expected_unit_text(instance, role=role))


def _write_new_root_file(path: pathlib.Path, payload: bytes, mode: int) -> None:
    _check_protected_ancestry(path.parent)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     mode)
    except OSError as error:
        raise Refused(f"could not exclusively create protected profile file: {path.name}") from error
    try:
        view = memoryview(payload)
        while view:
            count = os.write(fd, view)
            if count <= 0:
                raise Refused("protected profile write made no progress")
            view = view[count:]
        os.fchown(fd, 0, 0)
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)
    parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(parent_fd)
    finally:
        os.close(parent_fd)


def _publish_profile_dropin(path: pathlib.Path, payload: bytes,
                            previous: bytes | None) -> None:
    """Atomically create/replace one exact profile-owned systemd drop-in."""
    parent = path.parent
    _check_protected_ancestry(parent.parent)
    if parent.exists() or parent.is_symlink():
        _safe_root_dir(parent, mode=0o755)
    else:
        _mkdir(parent, mode=0o755)
    current = None
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        info = None
    except OSError as error:
        raise Refused("profile workspace drop-in cannot be inspected") from error
    if info is not None:
        if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o644 or info.st_nlink != 1):
            raise Refused("preserving profile workspace drop-in with unsafe metadata")
        try:
            current = path.read_bytes()
        except OSError as error:
            raise Refused("profile workspace drop-in is unavailable") from error
        if current == payload:
            return
        if previous is None or current != previous:
            raise Refused("profile workspace drop-in differs from the mapping")
    elif previous is not None:
        raise Refused("profile workspace drop-in disappeared during assignment")
    temp = parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o644)
    try:
        view = memoryview(payload)
        while view:
            count = os.write(fd, view)
            if count <= 0:
                raise Refused("profile workspace drop-in write made no progress")
            view = view[count:]
        os.fchown(fd, 0, 0)
        os.fchmod(fd, 0o644)
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        if info is None:
            os.link(temp, path, follow_symlinks=False)
            os.unlink(temp)
        else:
            os.replace(temp, path)
        directory_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except BaseException:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise


MAX_PROFILE_UNIT_BYTES = 64 * 1024


def _read_profile_unit_fd(fd: int, *, deadline: float | None = None) -> bytes:
    content = bytearray()
    while len(content) <= MAX_PROFILE_UNIT_BYTES:
        _stop_deadline_remaining(deadline, action="protected profile unit-file read")
        chunk = os.read(fd, min(8192, MAX_PROFILE_UNIT_BYTES + 1 - len(content)))
        _stop_deadline_remaining(deadline, action="protected profile unit-file read")
        if not chunk:
            break
        content.extend(chunk)
    if len(content) > MAX_PROFILE_UNIT_BYTES:
        raise Refused("profile unit exceeds its fixed byte limit")
    return bytes(content)


def _replace_legacy_profile_unit(path: pathlib.Path, payload: bytes,
                                 previous: bytes) -> None:
    """Atomically replace only a protected profile unit with exact approved old bytes."""
    parent = path.parent
    _check_protected_ancestry(parent)
    _safe_root_dir(parent, mode=0o755)
    parent_fd = os.open(
        parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    temp_name = f".{path.name}.{uuid.uuid4().hex}.tmp"
    temp_created = False
    try:
        old_fd = os.open(
            path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=parent_fd)
        try:
            old_info = os.fstat(old_fd)
            if (not stat.S_ISREG(old_info.st_mode) or old_info.st_uid != 0
                    or old_info.st_gid != 0 or stat.S_IMODE(old_info.st_mode) != 0o644
                    or old_info.st_nlink != 1):
                raise Refused("preserving profile unit with unsafe migration metadata")
            if _read_profile_unit_fd(old_fd) != previous:
                raise Refused("preserving profile unit changed before its authorized migration")
        finally:
            os.close(old_fd)

        temp_fd = os.open(
            temp_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600, dir_fd=parent_fd)
        temp_created = True
        try:
            view = memoryview(payload)
            while view:
                count = os.write(temp_fd, view)
                if count <= 0:
                    raise Refused("profile unit migration write made no progress")
                view = view[count:]
            os.fchown(temp_fd, 0, 0)
            os.fchmod(temp_fd, 0o644)
            os.fsync(temp_fd)
        finally:
            os.close(temp_fd)

        current_fd = os.open(
            path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=parent_fd)
        try:
            current_info = os.fstat(current_fd)
            if ((current_info.st_dev, current_info.st_ino) !=
                    (old_info.st_dev, old_info.st_ino)
                    or not stat.S_ISREG(current_info.st_mode)
                    or current_info.st_uid != 0 or current_info.st_gid != 0
                    or stat.S_IMODE(current_info.st_mode) != 0o644
                    or current_info.st_nlink != 1
                    or _read_profile_unit_fd(current_fd) != previous):
                raise Refused("preserving profile unit changed before atomic migration")
        finally:
            os.close(current_fd)

        os.replace(temp_name, path.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        temp_created = False
        os.fsync(parent_fd)
    except Refused:
        raise
    except OSError as error:
        raise Refused("profile unit could not be atomically migrated") from error
    finally:
        if temp_created:
            try:
                os.unlink(temp_name, dir_fd=parent_fd)
            except OSError:
                pass
        os.close(parent_fd)


def _migrate_profile_vm_unit_umask(instance) -> None:
    """Upgrade only the exact prior VM unit, after proving the profile is stopped."""
    _require_profile_units_stopped(instance)
    _check_protected_ancestry(PROFILE_UNIT_DIRECTORY)
    _safe_root_dir(PROFILE_UNIT_DIRECTORY, mode=0o755)
    for role in ("proxy", "workspace", "metrics"):
        unit = getattr(instance, f"{role}_unit")
        _verify_unit_bytes(unit, _expected_unit_text(instance, role=role))

    expected = _expected_unit_text(instance, role="vm")
    umask_line = b"UMask=0077\n"
    if expected.count(umask_line) != 1:
        raise Refused("fixed VM unit renderer has no unique private umask")
    legacy = expected.replace(umask_line, b"", 1)
    path = PROFILE_UNIT_DIRECTORY / instance.vm_unit
    try:
        current_fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            info = os.fstat(current_fd)
            current = _read_profile_unit_fd(current_fd)
        finally:
            os.close(current_fd)
    except OSError as error:
        raise Refused(f"protected profile unit is unavailable: {instance.vm_unit}") from error
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != 0 or info.st_gid != 0
            or stat.S_IMODE(info.st_mode) != 0o644 or info.st_nlink != 1):
        raise Refused("preserving profile VM unit with unsafe migration metadata")
    if current == legacy:
        _replace_legacy_profile_unit(path, expected, legacy)
    elif current != expected:
        raise Refused(
            f"preserving profile unit that differs from its fixed renderer: {instance.vm_unit}")

    # Reload even when the file is already current: this also recovers a prior
    # crash after atomic rename but before systemd observed the new bytes.
    subprocess.run(["/usr/bin/systemctl", "daemon-reload"],
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=30, check=True)
    for role in PROFILE_UNIT_ROLES:
        unit = getattr(instance, f"{role}_unit")
        _verify_unit_bytes(unit, _expected_unit_text(instance, role=role))


def _expected_unit_text(instance, *, role: str) -> bytes:
    # Unit bytes are regenerated by the same fixed, signed renderer used at install.
    helper = str(FIXED_HELPER)
    if role == "vm":
        vm_dependencies = [instance.proxy_unit, instance.metrics_unit]
        read_only_paths = [str(instance.base_path), str(instance.seed)]
        if instance.workspace_mode != "guest-local":
            vm_dependencies.insert(1, instance.workspace_unit)
            read_only_paths.append(str(instance.workspace_socket))
        dependencies = " ".join(vm_dependencies)
        return (
            "[Unit]\n"
            f"Description=Little Mester named VM profile {instance.name}\n"
            f"Requires={dependencies}\n"
            f"After={dependencies}\n"
            f"BindsTo={dependencies}\n\n"
            "[Service]\nType=exec\n"
            f"User={instance.owner_uid}\n"
            "UMask=0077\n"
            f"ExecStart=!/usr/bin/python3 -I {helper} service qemu {instance.name}\n"
            f"ExecStartPost=!/usr/bin/python3 -I {helper} service guest-ready {instance.name} $MAINPID\n"
            f"ExecStop=!/usr/bin/python3 -I {helper} service qmp-stop {instance.name} $MAINPID\n"
            "Restart=no\nKillMode=control-group\nKillSignal=SIGTERM\n"
            "TimeoutStartSec=16min\nTimeoutStopSec=25s\nSendSIGKILL=yes\n"
            f"MemoryMax={_profile_cgroup_cap_bytes(instance)}\n"
            "DevicePolicy=closed\nDeviceAllow=/dev/kvm rw\nNoNewPrivileges=yes\n"
            "CapabilityBoundingSet=CAP_SETUID CAP_SETGID\nPrivateTmp=yes\nPrivateDevices=no\n"
            "ProtectHome=yes\nProtectSystem=strict\nProtectKernelTunables=yes\n"
            "ProtectKernelModules=yes\nProtectControlGroups=yes\nRestrictSUIDSGID=yes\n"
            "LockPersonality=yes\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n"
            f"ReadOnlyPaths={' '.join(read_only_paths)}\n"
            f"ReadWritePaths={instance.disk} {instance.qmp_runtime} "
            f"{_profile_readiness_runtime(instance)} {CODE_LOCK} {CONTROL_LOCK_ROOT}\n"
        ).encode("ascii")
    if role == "proxy":
        return (
            "[Unit]\n"
            f"Description=Little Mester restricted egress proxy for profile {instance.name}\n"
            "After=network-online.target\nWants=network-online.target\n"
            f"Before={instance.vm_unit}\nPartOf={instance.vm_unit}\n\n"
            "[Service]\nType=exec\n"
            f"ExecStart=/usr/bin/python3 -I {helper} service proxy {instance.name}\n"
            f"ExecStartPost=/usr/bin/python3 -I {helper} service proxy-ready {instance.name}\n"
            "Restart=no\nKillMode=control-group\nTimeoutStopSec=10s\n"
            "NoNewPrivileges=yes\nCapabilityBoundingSet=CAP_SETUID CAP_SETGID\n"
            "PrivateTmp=yes\nPrivateDevices=yes\nProtectHome=yes\nProtectSystem=strict\n"
            "ProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectControlGroups=yes\n"
            "RestrictSUIDSGID=yes\nLockPersonality=yes\n"
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n"
            f"ReadWritePaths={instance.proxy_runtime} {CODE_LOCK} {CONTROL_LOCK_ROOT}\n"
        ).encode("ascii")
    if role == "workspace":
        if instance.workspace_uid is None:
            # This is a byte-for-byte compatibility renderer for pre-workspace-
            # account mappings, used only to inspect/remove their old unit file.
            # Legacy workspace execution is refused; never launch this older
            # direct virtiofsd path from the updated helper.
            owner = pwd.getpwuid(instance.owner_uid)
            legacy_argv = (
                "/usr/bin/virtiofsd", "--socket-path", "/run/profile/virtiofs.sock",
                "--shared-dir", "/workspace", "--sandbox", "namespace",
                "--no-announce-submounts", f"--uid-map=:1000:{instance.owner_uid}:1:",
                f"--gid-map=:1000:{owner.pw_gid}:1:",
            )
            legacy_command = " ".join(shlex.quote(arg) for arg in legacy_argv)
            return (
                "[Unit]\n"
                f"Description=Little Mester workspace export for profile {instance.name}\n"
                f"Before={instance.vm_unit}\nPartOf={instance.vm_unit}\n\n"
                "[Service]\nType=exec\n"
                f"User={instance.owner_uid}\nGroup={owner.pw_gid}\n"
                f"SupplementaryGroups=lm-vm-control {instance.vm_user}\n"
                "UMask=0007\n"
                f"RootDirectory={PROFILE_VIRTIOFS_ROOT}\n"
                "RootDirectoryStartOnly=yes\n"
                f"ExecStartPre=+/usr/bin/python3 -I {helper} service workspace-check {instance.name}\n"
                f"ExecStart={legacy_command}\n"
                f"ExecStartPost=+/usr/bin/python3 -I {helper} service workspace-socket-ready {instance.name}\n"
                "Restart=no\nKillMode=control-group\nTimeoutStopSec=10s\n"
                "NoNewPrivileges=yes\n"
                "CapabilityBoundingSet=CAP_SETUID CAP_SETGID\n"
                "AmbientCapabilities=CAP_SETUID CAP_SETGID\nPrivateUsers=yes\n"
                "ProtectProc=invisible\nProcSubset=all\n"
                "TemporaryFileSystem=/proc/sys/fs:ro\n"
                "BindReadOnlyPaths=/etc/group:/etc/group "
                "/etc/nsswitch.conf:/etc/nsswitch.conf "
                "/etc/passwd:/etc/passwd /etc/subgid:/etc/subgid /etc/subuid:/etc/subuid "
                "/proc/sys/fs/nr_open:/proc/sys/fs/nr_open\n"
                "PrivateTmp=yes\n"
                "PrivateDevices=yes\nProtectHome=yes\nProtectSystem=strict\n"
                "ProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectControlGroups=yes\n"
                "RestrictSUIDSGID=yes\nLockPersonality=yes\n"
                "RestrictAddressFamilies=AF_UNIX\nDevicePolicy=closed\nDeviceAllow=/dev/null r\n"
                "ReadWritePaths=/workspace /run/profile\n"
            ).encode("ascii")
        policy = _workspace_policy(instance)
        return (
            "[Unit]\n"
            f"Description=Little Mester workspace export for profile {instance.name}\n"
            f"Before={instance.vm_unit}\nPartOf={instance.vm_unit}\n\n"
            "[Service]\nType=notify\nNotifyAccess=all\n"
            f"RuntimeDirectory={instance.workspace_unit.removesuffix('.service')}-staging\n"
            "RuntimeDirectoryMode=0700\n"
            "UMask=0007\n"
            "PrivateNetwork=no\n"
            f"ExecStart=/usr/bin/python3 -B -I {helper} service workspace {instance.name}\n"
            f"ExecStartPost=/usr/bin/python3 -B -I {helper} service workspace-socket-ready {instance.name}\n"
            "Restart=no\nKillMode=control-group\nTimeoutStartSec=45s\nTimeoutStopSec=10s\nSendSIGKILL=yes\n"
            "NoNewPrivileges=yes\n"
            f"CapabilityBoundingSet={policy.BOOTSTRAP_CAP_NAMES}\n"
            "PrivateTmp=yes\n"
            "ProtectHome=yes\nProtectSystem=strict\n"
            f"BindReadOnlyPaths={PROFILE_VIRTIOFS_ROOT}\n"
            "ProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectControlGroups=yes\n"
            "RestrictSUIDSGID=yes\nLockPersonality=yes\n"
            "RestrictAddressFamilies=AF_UNIX\nDevicePolicy=closed\nDeviceAllow=/dev/null r\n"
            f"ReadWritePaths=/workspace /run/profile /run/{instance.workspace_unit.removesuffix('.service')}-staging {CODE_LOCK} {CONTROL_LOCK_ROOT}\n"
        ).encode("ascii")
    if role == "metrics":
        return (
            "[Unit]\n"
            f"Description=Little Mester isolated host metrics for profile {instance.name}\n"
            f"Before={instance.vm_unit}\nPartOf={instance.vm_unit}\n\n"
            "[Service]\nType=exec\n"
            f"User={instance.vm_user}\nGroup={instance.vm_user}\n"
            "UMask=0177\n"
            f"ExecStart=+/usr/bin/python3 -B -I {helper} service metrics {instance.name}\n"
            "Restart=no\nKillMode=control-group\nTimeoutStopSec=5s\n"
            "NoNewPrivileges=yes\nCapabilityBoundingSet=CAP_SETUID CAP_SETGID\n"
            "PrivateTmp=yes\nPrivateDevices=no\nProtectHome=yes\nProtectSystem=strict\n"
            "ProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectControlGroups=yes\n"
            "RestrictSUIDSGID=yes\nLockPersonality=yes\nRestrictAddressFamilies=AF_UNIX\n"
            "DevicePolicy=closed\nDeviceAllow=/dev/nvidiactl rw\n"
            + "".join(f"DeviceAllow=/dev/nvidia{index} rw\n" for index in range(8))
            + f"ReadWritePaths={instance.qmp_runtime}\n"
            + f"ExecStartPost=+/usr/bin/python3 -B -I {helper} service metrics-ready {instance.name}\n"
        ).encode("ascii")
    raise Refused("unsupported profile unit renderer role")


def _expected_workspace_dropin(instance) -> bytes:
    if instance.kind != "profile" or instance.workspace_path is None:
        raise Refused("profile has no complete protected workspace assignment")
    bind_workspace = _workspace_policy(instance)._systemd_bind_path(
        instance.workspace_path, pathlib.Path("/workspace")).splitlines()[1]
    bind_runtime = f"BindPaths={instance.workspace_runtime}:/run/profile"
    root_only = "RootDirectoryStartOnly=yes\n" if instance.workspace_uid is None else ""
    return ("[Service]\n" + root_only
            + f"{bind_workspace}\n{bind_runtime}\n").encode("ascii")


def _verify_unit_bytes(unit: str, expected: bytes) -> None:
    path = PROFILE_UNIT_DIRECTORY / unit
    try:
        info = os.lstat(path)
        actual = path.read_bytes()
    except OSError as error:
        raise Refused(f"protected profile unit is unavailable: {unit}") from error
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != 0 or info.st_gid != 0
            or stat.S_IMODE(info.st_mode) != 0o644 or info.st_nlink != 1
            or actual != expected):
        raise Refused(f"protected profile unit differs from its fixed renderer: {unit}")


def _verify_workspace_dropin(instance, expected: bytes | None, *,
                             deadline: float | None = None) -> None:
    path = instance.workspace_dropin
    if expected is None:
        try:
            os.lstat(path)
        except FileNotFoundError:
            return
        except OSError as error:
            raise Refused("profile workspace service configuration cannot be inspected") from error
        raise Refused("profile workspace service configuration is unexpectedly present")
    _check_protected_ancestry(path.parent)
    try:
        fd = os.open(
            path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise Refused("profile workspace service configuration is unavailable") from error
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_gid != 0
                or stat.S_IMODE(before.st_mode) != 0o644 or before.st_nlink != 1
                or before.st_size > MAX_PROFILE_UNIT_BYTES):
            raise Refused("profile workspace service configuration has unsafe metadata")
        _stop_deadline_remaining(deadline, action="profile workspace drop-in read")
        actual = _read_profile_unit_fd(fd, deadline=deadline)
        _stop_deadline_remaining(deadline, action="profile workspace drop-in read")
        after = os.fstat(fd)
        current = os.stat(path, follow_symlinks=False)
        if ((after.st_dev, after.st_ino, after.st_size)
                != (before.st_dev, before.st_ino, before.st_size)
                or (current.st_dev, current.st_ino)
                != (before.st_dev, before.st_ino)):
            raise Refused("profile workspace service configuration changed while read")
        _stop_deadline_remaining(deadline, action="profile workspace drop-in read")
        if actual != expected:
            raise Refused("profile workspace service configuration differs from its mapping")
    finally:
        os.close(fd)


def _verify_profile_workspace_configuration(
        instance, mapping: dict, *, deadline: float | None = None) -> None:
    """Verify host export configuration only for modes that use that export."""
    if _guest_local_workspace(mapping):
        return
    expected = (_expected_workspace_dropin(instance)
                if _host_assigned_workspace(mapping) else None)
    _verify_workspace_dropin(instance, expected, deadline=deadline)


def _verify_profile_virtiofs_root() -> None:
    path = pathlib.Path("/usr/lib/little-mester-vm/runtime-root.py")
    spec = importlib.util.spec_from_file_location("profile_runtime_root", path)
    if spec is None or spec.loader is None:
        raise Refused("shared minimal-root verifier is unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    try:
        module.verify(PROFILE_VIRTIOFS_ROOT, PROFILE_VIRTIOFS_ROOT_RECIPE)
    except (OSError, ValueError, RuntimeError) as error:
        raise Refused(str(error)) from error


def _service_workspace(name: str) -> None:
    if os.geteuid() != 0:
        raise Refused("profile workspace preflight requires its fixed systemd service")
    maintenance_fd = _take_maintenance_lock(exclusive=False)
    code_fd = None
    sha_fd = None
    try:
        code_fd = _take_code_lock()
        _core_mapping, mapping, instance = _load_profile(name)
        _require_recorded_workspace_account(mapping)
        sha_fd = _take_sha_lock(mapping["runtime"]["sha"], exclusive=False, create=True)
        if _runtime_manifest(mapping["runtime"]["sha"]) != mapping["runtime"]["manifest_sha256"]:
            raise Refused("pinned profile workspace runtime changed before start")
        if not _host_assigned_workspace(mapping):
            raise Refused("profile workspace service has no host-assigned workspace")
        workspace_record = mapping["workspace"]
        if "identity" not in workspace_record:
            raise Refused(
                "assigned workspace predates durable identity; explicitly revalidate it "
                "with --dir and --reassign while the profile is stopped")
        _require_profile_workspace_reservations_resolved(_profile_catalog_mappings())
        if not _guest_local_workspace(mapping):
            _verify_profile_virtiofs_root()
        _verify_unit_bytes(instance.workspace_unit, _expected_unit_text(instance, role="workspace"))
        policy = _workspace_policy(instance)
        _verify_workspace_dropin(instance, _expected_workspace_dropin(instance))
        try:
            live = policy.inspect_workspace_identity(pathlib.Path("/workspace"))
            if live["identity"] != workspace_record["identity"]:
                raise Refused("assigned profile workspace durable identity changed")
            policy.verify_profile_share(
                pathlib.Path("/workspace"), device=live["device"], inode=live["inode"])
            runtime_info = os.lstat(pathlib.Path("/run/profile"))
            runtime_mount = policy._mount_context(pathlib.Path("/run/profile"))
        except (OSError, policy.Refused) as error:
            if isinstance(error, Refused):
                raise
            raise Refused("profile workspace service binds are unavailable") from error
        control_gid = grp.getgrnam("lm-vm-control").gr_gid
        if (not stat.S_ISDIR(runtime_info.st_mode) or stat.S_ISLNK(runtime_info.st_mode)
                or runtime_info.st_uid != 0 or runtime_info.st_gid != control_gid
                or stat.S_IMODE(runtime_info.st_mode) != 0o750
                or not runtime_mount.get("is_exact_mountpoint")):
            raise Refused("profile socket-directory bind differs from its protected identity")
        try:
            policy.bootstrap_workspace(
                shared_dir=pathlib.Path("/workspace"),
                socket_dir=pathlib.Path("/run/profile"),
                owner_uid=instance.owner_uid, socket_uid=instance.owner_uid,
                socket_gid=instance.vm_gid, service_name=instance.workspace_user,
                device=live["device"], inode=live["inode"],
                lock_fds=(maintenance_fd, code_fd, sha_fd), unit=instance.workspace_unit)
        except policy.Refused as error:
            raise Refused(str(error)) from error
    finally:
        if code_fd is not None:
            os.close(code_fd)
        if sha_fd is not None:
            os.close(sha_fd)
        os.close(maintenance_fd)


def _service_workspace_socket_ready(name: str) -> None:
    if os.geteuid() != 0:
        raise Refused("profile socket readiness requires its fixed systemd service")
    _core_mapping, mapping, instance = _load_profile(name)
    _require_recorded_workspace_account(mapping)
    if not _host_assigned_workspace(mapping):
        raise Refused("profile socket readiness has no host-assigned workspace")
    _verify_unit_bytes(instance.workspace_unit, _expected_unit_text(instance, role="workspace"))
    # Resolve the pinned policy while its root-only enrollment record is still
    # readable. Verify virtiofsd has finished its namespace setup and reached
    # its vhost-user accept loop before normalizing the socket path. A connect
    # probe would consume virtiofsd's single-client listener.
    policy = _workspace_policy(instance)
    _verify_profile_workspace_started(instance, mapping, during_start=True)
    policy.verify_profile_service_socket(
        pathlib.Path("/run/profile"), pathlib.Path("/run/profile/virtiofs.sock"),
        owner_uid=instance.owner_uid, vm_gid=instance.vm_gid)


def _verify_profile_workspace_started(instance, mapping: dict, *,
                                      during_start: bool = False) -> None:
    """Prove the fixed daemon completed confinement and initialized its listener."""
    if os.geteuid() != 0:
        raise Refused("profile workspace startup verification requires its fixed owner operation")
    _require_recorded_workspace_account(mapping)
    workspace = mapping.get("workspace")
    if not _host_assigned_workspace(mapping):
        raise Refused("profile workspace startup verification has no host assignment")
    if "identity" not in workspace:
        raise Refused(
            "assigned workspace predates durable identity; explicitly revalidate it "
            "with --dir and --reassign while the profile is stopped")
    _require_profile_workspace_reservations_resolved(_profile_catalog_mappings())
    policy = _workspace_policy(instance)
    try:
        visible_path = (pathlib.Path("/workspace") if during_start
                        else pathlib.Path(workspace["path"]))
        live = policy.inspect_workspace_identity(visible_path)
        if live["identity"] != workspace["identity"]:
            raise Refused("assigned profile workspace durable identity changed")
        policy.workspace_ready(unit=instance.workspace_unit, service_name=instance.workspace_user,
                               owner_uid=instance.owner_uid, device=live["device"],
                               inode=live["inode"])
        confirmed = policy.inspect_workspace_identity(visible_path)
        if (confirmed["identity"] != workspace["identity"]
                or (confirmed["device"], confirmed["inode"], confirmed["mount_id"])
                != (live["device"], live["inode"], live["mount_id"])):
            raise Refused("assigned profile workspace changed during readiness verification")
        policy.verify_profile_service_socket(
            instance.workspace_runtime, instance.workspace_socket,
            owner_uid=instance.owner_uid, vm_gid=instance.vm_gid)
    except policy.Refused as error:
        raise Refused(str(error)) from error


def _profile_workspace_record(instance, raw_path: str, repository: str,
                              *, unsafe_recurse: bool) -> dict:
    if instance.workspace_uid is None or instance.workspace_gid is None:
        raise Refused(
            "legacy profile has no recorded workspace service identity; "
            "workspace assignment is disabled without migrating its mapping")
    if (not isinstance(raw_path, str) or not raw_path or len(raw_path.encode("utf-8")) > 4096
            or not isinstance(repository, str) or not repository.startswith("/")
            or type(unsafe_recurse) is not bool):
        raise Refused("profile workspace request is malformed")
    path = pathlib.Path(raw_path)
    if not path.is_absolute() or str(path) != os.path.normpath(str(path)):
        raise Refused("profile workspace must be a canonical absolute path")
    owner = pwd.getpwuid(instance.owner_uid)
    policy = _workspace_policy(instance)
    fd = -1
    try:
        fd, opened = policy.open_directory_nofollow(path)
        repository_path = pathlib.Path(repository).resolve(strict=True)
        if not repository_path.is_dir():
            raise Refused("profile workspace repository boundary is not a directory")
        workspace = policy.validate_workspace(
            str(path), uid=instance.owner_uid, home=pathlib.Path(owner.pw_dir),
            repository=repository_path,
            protected_roots=(pathlib.Path("/etc/little-mester-vm"),
                             pathlib.Path("/var/lib/little-mester-vm"),
                             pathlib.Path("/opt/little-mester"),
                             _runtime_root(), instance.state_root, instance.config_root),
            mountpoints=policy._mountpoints(), unsafe_recurse=unsafe_recurse)
        opened_identity, opened_mount_id = policy._native_directory_identity(fd)
        snapshot = policy.inspect_workspace_identity(path)
        final = os.fstat(fd)
        current = os.stat(path, follow_symlinks=False)
        if (workspace.path != path
                or (opened.st_dev, opened.st_ino) != workspace.identity
                or (final.st_dev, final.st_ino) != workspace.identity
                or (current.st_dev, current.st_ino) != workspace.identity
                or snapshot["identity"] != opened_identity
                or snapshot["device"] != final.st_dev
                or snapshot["inode"] != final.st_ino
                or snapshot["mount_id"] != opened_mount_id):
            raise Refused("profile workspace changed while its identity was validated")
        policy._systemd_bind_path(path, pathlib.Path("/workspace"))
        return {"path": str(path), "identity": snapshot["identity"]}
    except (OSError, policy.Refused) as error:
        if isinstance(error, Refused):
            raise
        raise Refused(f"profile workspace validation failed: {error}") from error
    finally:
        if fd >= 0:
            os.close(fd)


def _verify_profile_workspace_record(instance, record: dict) -> dict:
    if "identity" not in record:
        raise Refused(
            "assigned workspace predates durable identity; explicitly revalidate it "
            "with --dir and --reassign while the profile is stopped")
    policy = _workspace_policy(instance)
    path = pathlib.Path(record["path"])
    try:
        live = policy.inspect_workspace_identity(path)
        current = live["info"]
        if (current.st_uid != instance.owner_uid
                or current.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
                or live["identity"] != record["identity"]):
            raise Refused("assigned profile workspace identity changed")
        policy.reject_nested_mounts(policy._mountpoints(), share_root=path)
        policy._systemd_bind_path(path, pathlib.Path("/workspace"))
        return live
    except (OSError, policy.Refused) as error:
        if isinstance(error, Refused):
            raise
        raise Refused("assigned profile workspace is unavailable or unsafe") from error


def _workspace_chain_overlaps(policy, path: pathlib.Path, other: pathlib.Path) -> bool:
    left = policy.directory_identity_chain(path)
    right = policy.directory_identity_chain(other)
    return left[-1] in right or right[-1] in left


def _require_profile_workspace_reservations_resolved(mappings: dict[str, dict]) -> None:
    """Do not start any export while a legacy peer's location is ambiguous."""
    if any(_host_assigned_workspace(mapping) and "identity" not in mapping["workspace"]
           for mapping in mappings.values()):
        raise Refused(
            "named profile start is blocked by an unresolved legacy workspace reservation; "
            "each affected profile owner must revalidate through public up --dir "
            "<existing-path> --reassign while stopped")


def _check_profile_workspace_overlap(core, instance, record: dict) -> None:
    """Check identities that are provable; start admission gates legacy peers."""
    try:
        entries = sorted(MAPPING_ROOT.iterdir(), key=lambda item: item.name)
    except OSError as error:
        raise Refused("profile catalog cannot be inspected for workspace overlap") from error
    policy = _workspace_policy(instance)
    selected = pathlib.Path(record["path"])
    for entry in entries:
        if entry.name == instance.name:
            continue
        if not entry.is_dir() or entry.is_symlink():
            raise Refused("profile catalog contains an unsafe workspace reference")
        other_mapping, other_instance = core.load_mapping(entry.name, require_ready=False)
        other = other_mapping["workspace"]
        if not _host_assigned_workspace(other_mapping):
            continue
        if "identity" not in other:
            # The old device/inode/mount tuple cannot prove where the assigned
            # tree moved, including when another Btrfs subvolume reuses inode
            # 256. Permit an owner to record a new baseline, but keep every
            # named-profile start blocked until all such peer records have
            # individually been revalidated. Their new native assignments are
            # checked against each other before any export can start.
            continue
        _verify_profile_workspace_record(other_instance, other)
        if _workspace_chain_overlaps(policy, selected, pathlib.Path(other["path"])):
            raise Refused("profile workspace overlaps another named profile assignment")


def _commit_profile_workspace(core, mapping: dict, instance, record: dict):
    _require_recorded_workspace_account(mapping)
    # The operation/catalog leases held by the caller serialize assignment
    # with profile lifecycle requests. ActiveState alone is not revocation:
    # a failed unit can still have descendants holding the old export. This
    # barrier also applies to an unchanged assignment: up from failed must
    # prove all old holders gone before later socket cleanup and restart.
    units = _profile_unit_names(instance)
    previous_cgroups = {}
    for unit in units:
        state = _query_systemd_unit(unit)
        if state["LoadState"] != "loaded":
            raise Refused("workspace assignment requires known loaded consumer units")
        previous_cgroups[unit] = state["ControlGroup"]
    with _system_vm_lease(instance, mapping):
        policy = core._instance_policy()
        try:
            stop_result = policy.stop_active_instance_services(instance)
        except policy.InvalidInstance as error:
            raise Refused("workspace assignment could not stop old consumers") from error
        returncode = stop_result.returncode
    if returncode:
        raise Refused("workspace assignment could not stop old consumers")
    try:
        deadline = stop_result.deadline
        stopped_states = {}
        for unit in units:
            _stop_deadline_remaining(
                deadline, action="workspace stopped-unit verification")
            state = _query_systemd_unit(unit, deadline=deadline)
            _stop_deadline_remaining(
                deadline, action="workspace stopped-unit verification")
            stopped_states[unit] = state
        if any(state["LoadState"] != "loaded" or state["ActiveState"] not in ("inactive", "failed")
               or state["MainPID"] != "0" for state in stopped_states.values()):
            raise Refused("workspace consumers remain active or ambiguous after stop")
        failed = [unit for unit, state in stopped_states.items() if state["ActiveState"] == "failed"]
        if not failed:
            _require_profile_units_stopped(instance, deadline=deadline)
        # systemd may clear ControlGroup once inactive. Inspect the captured
        # pre-stop path as well as the current renderer's fixed slice fallback.
        # Do not assume an older effective unit could never use another slice.
        for unit in units:
            paths = {f"/system.slice/{unit}", previous_cgroups[unit],
                     stopped_states[unit]["ControlGroup"]} - {""}
            for path in sorted(paths):
                _stop_deadline_remaining(
                    deadline, action="workspace cgroup revocation proof")
                _require_empty_cgroup_tree(path, unit=unit, deadline=deadline)
                _stop_deadline_remaining(
                    deadline, action="workspace cgroup revocation proof")
        _check_profile_jobs(units, deadline=deadline)
        if failed:
            # A stop can leave a failed unit failed. Clear that state only
            # after all old holders/jobs/ports have been proved gone, then
            # independently require the same inactive postcondition as a
            # normal stopped start. Never mask live failed-unit evidence.
            _assert_profile_ports_unbound(instance, deadline=deadline)
            remaining = _stop_deadline_remaining(
                deadline, action="workspace failure-state reset")
            reset = subprocess.run(["/usr/bin/systemctl", "reset-failed", *failed],
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL,
                                   timeout=min(10, remaining), check=False)
            _stop_deadline_remaining(
                deadline, action="workspace failure-state reset")
            if reset.returncode:
                raise Refused("workspace consumer failure state could not be reset")
            _require_profile_units_stopped(instance, deadline=deadline)
            _check_profile_jobs(units, deadline=deadline)
        _stop_deadline_remaining(deadline, action="workspace revocation proof")
    except Refused as error:
        raise Refused("workspace assignment requires all old consumers to be gone") from error
    updated = json.loads(json.dumps(mapping))
    updated["workspace"] = record
    next_instance = core.instance_from_mapping(
        updated, expected_name=instance.name, expected_owner_uid=instance.owner_uid,
        require_ready=True)
    if record is not None:
        _verify_profile_workspace_record(next_instance, record)
        _check_profile_workspace_overlap(core, next_instance, record)
    expected = _expected_workspace_dropin(next_instance)
    previous = (None if mapping["workspace"] is None
                else _expected_workspace_dropin(instance))
    _stop_deadline_remaining(
        deadline, action="workspace assignment before publication")
    _publish_profile_dropin(instance.workspace_dropin, expected, previous)
    if updated != mapping:
        mapping_path = MAPPING_ROOT / instance.name / "profile.json"
        try:
            info = os.lstat(mapping_path)
        except OSError as error:
            raise Refused("protected profile mapping disappeared during workspace assignment") from error
        if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 1):
            raise Refused("protected profile mapping changed during workspace assignment")
        core.atomic_write_mapping(mapping_path, updated,
                                  expected_existing=(info.st_dev, info.st_ino))
    subprocess.run(["/usr/bin/systemctl", "daemon-reload"],
                   stdin=subprocess.DEVNULL, timeout=30, check=True)
    _verify_workspace_dropin(next_instance, expected)
    return updated, next_instance


def _prepare_profile_workspace(core, mapping: dict, instance, *,
                               workspace_path: str | None, repository: str | None,
                               unsafe_recurse: bool, reassign: bool):
    _require_recorded_workspace_account(mapping)
    if type(unsafe_recurse) is not bool or type(reassign) is not bool:
        raise Refused("profile workspace flags are malformed")
    if _guest_local_workspace(mapping):
        if workspace_path is not None or unsafe_recurse or reassign:
            raise Refused(
                "guest-local workspace mode is fixed at profile installation; "
                "install a separate host-assigned profile to export a host directory")
        return mapping, instance
    if workspace_path is None:
        if unsafe_recurse or reassign:
            raise Refused("profile workspace flags require an explicit workspace path")
        if mapping["workspace"] is None:
            raise Refused("named profile has no workspace; pass --dir on its first up")
        record = mapping["workspace"]
        _verify_profile_workspace_record(instance, record)
    else:
        if repository is None:
            raise Refused("profile workspace selection requires the repository boundary")
        record = _profile_workspace_record(
            instance, workspace_path, repository, unsafe_recurse=unsafe_recurse)
        previous = mapping["workspace"]
        if previous != record and previous is not None and not reassign:
            raise Refused("profile workspace is already assigned; use --reassign while stopped")
        if previous != record and reassign is False and previous is not None:
            raise Refused("profile workspace identity changed; explicit --reassign is required")
    _check_profile_workspace_overlap(core, instance, record)
    return _commit_profile_workspace(core, mapping, instance, record)


def _guest_local_workspace(mapping: dict) -> bool:
    return mapping.get("workspace") == {"kind": "guest-local"}


def _host_assigned_workspace(mapping: dict) -> bool:
    workspace = mapping.get("workspace")
    return isinstance(workspace, dict) and "path" in workspace


def _install_profile(name: str, runtime_sha: str, caller_uid: int, *,
                     workspace_mode: str | None = None) -> None:
    _require_owner(caller_uid)
    lock_fd = _take_code_lock()
    try:
        _install_profile_locked(name, runtime_sha, caller_uid,
                                 workspace_mode=workspace_mode)
    finally:
        os.close(lock_fd)


def _install_profile_locked(name: str, runtime_sha: str, caller_uid: int, *,
                            workspace_mode: str | None = None) -> None:
    _require_owner(caller_uid)
    if caller_uid <= 0:
        raise Refused("profile owner UID is outside the accepted range")
    if workspace_mode not in (None, "host-assigned", "guest-local"):
        raise Refused("profile workspace mode is unsupported")
    runtime_manifest = _runtime_manifest(runtime_sha)
    runtime_api = _runtime_manifest_api(runtime_sha)
    port, reservations, existing, install_lock_fd = _reserve_profile_install(
        name, caller_uid, workspace_mode=workspace_mode, runtime_api=runtime_api)
    if existing is not None:
        operation_fd = _take_profile_operation_lock(name)
        sha_lock_fd = None
        try:
            sha_lock_fd = _take_sha_lock(runtime_sha, exclusive=False, create=True)
            core = _core()
            try:
                current, instance = core.load_mapping(
                    name, expected_owner_uid=caller_uid, require_ready=False)
            except (core.Refused, OSError) as error:
                raise Refused("profile metadata is unavailable or invalid during install") from error
            if current != existing:
                raise Refused("profile changed during install preflight; retry the explicit install")
            current_workspace_mode = (
                "guest-local" if _guest_local_workspace(current) else "host-assigned")
            if (current_workspace_mode == "guest-local"
                    and not _runtime_supports_guest_local(runtime_api)):
                raise Refused(
                    "guest-local profile requires a runtime with guest-local support")
            if (workspace_mode is not None
                    and workspace_mode != current_workspace_mode):
                raise Refused(
                    "profile workspace mode is immutable after installation; "
                    "install a separate named profile for another workspace mode")
            if (current["owner_uid"] != caller_uid
                    or current["runtime"]["sha"] != runtime_sha
                    or current["runtime"]["manifest_sha256"] != runtime_manifest
                    or current["runtime"]["runtime_api"] != runtime_api):
                raise Refused("profile name is already pinned to a different owner or runtime SHA")
            if current["state"] == "ready":
                _load_profile(name, owner_uid=caller_uid)
                print(f"Named profile {name} is already installed and remains pinned to {runtime_sha}.")
            elif current["state"] == "unprovisioned":
                with _provision(
                        instance,
                        expected_manifest_sha256=current["runtime"]["manifest_sha256"],
                        base_sha256=current["base"]["source_sha256"]) as provision:
                    _start_profile_reprovision(core, current, instance, provision)
            elif (current["state"] == "installing"
                  and current["transaction"]["operation"] == "install"
                  and current["transaction"]["mode"] == "reprovision"):
                with _provision(
                        instance,
                        expected_manifest_sha256=current["runtime"]["manifest_sha256"],
                        base_sha256=current["base"]["source_sha256"]) as provision:
                    _resume_profile_reprovision(current, instance, provision)
            else:
                raise Refused("preserving an incomplete or foreign profile lifecycle transaction")
        finally:
            if sha_lock_fd is not None:
                os.close(sha_lock_fd)
            os.close(operation_fd)
        return
    assert port is not None
    sha_lock_fd = None
    try:
        assert install_lock_fd is not None
        effective_workspace_mode = workspace_mode or "host-assigned"
        sha_lock_fd = _take_sha_lock(runtime_sha, exclusive=False, create=True)
        if (effective_workspace_mode == "guest-local"
                and not _runtime_supports_guest_local(runtime_api)):
            raise Refused(
                "guest-local install requires a runtime with guest-local session and QEMU support")
        _install_profile_new(name, runtime_sha, caller_uid, port,
                             runtime_manifest, install_lock_fd,
                             workspace_mode=effective_workspace_mode,
                             runtime_api=runtime_api)
    finally:
        if sha_lock_fd is not None:
            os.close(sha_lock_fd)
        for listener in reservations:
            listener.close()
        if install_lock_fd is not None:
            os.close(install_lock_fd)


def _install_profile_new(name: str, runtime_sha: str, caller_uid: int,
                         ssh_port: int, runtime_manifest: str,
                         install_lock_fd: int, *,
                         workspace_mode: str = "host-assigned",
                         runtime_api: int | None = None) -> None:
    if workspace_mode not in ("host-assigned", "guest-local"):
        raise Refused("profile workspace mode is unsupported")
    provisional = _instance(name, caller_uid, runtime_sha, ssh_port=ssh_port,
                            workspace_mode=workspace_mode)
    with _provision(provisional,
                    expected_manifest_sha256=runtime_manifest) as provision:
        options = ({"workspace_mode": workspace_mode}
                   if workspace_mode != "host-assigned" else {})
        _install_profile_new_with_provisioner(
            name, runtime_sha, caller_uid, ssh_port, runtime_manifest,
            install_lock_fd, provisional, provision, runtime_api=runtime_api, **options)


def _install_profile_new_with_provisioner(
        name: str, runtime_sha: str, caller_uid: int, ssh_port: int,
        runtime_manifest: str, install_lock_fd: int, provisional, provision, *,
        workspace_mode: str = "host-assigned", runtime_api: int | None = None) -> None:
    if workspace_mode not in ("host-assigned", "guest-local"):
        raise Refused("profile workspace mode is unsupported")
    runtime_api = PROFILE_RUNTIME_API if runtime_api is None else runtime_api
    if (type(runtime_api) is not int or runtime_api not in SUPPORTED_PROFILE_RUNTIME_APIS
            or workspace_mode == "guest-local"
            and not _runtime_supports_guest_local(runtime_api)):
        raise Refused("profile runtime does not support the selected workspace mode")
    if not (22223 <= provisional.ssh_port <= 23220):
        raise Refused("fixed named-profile SSH port is outside its approved range")

    vm_uid, vm_gid = _create_account(
        provisional.vm_user, provisional.vm_state,
        marker=_profile_account_marker(caller_uid, name, "vm"))
    proxy_uid, proxy_gid = _create_account(
        provisional.proxy_user, pathlib.Path("/var/empty"),
        marker=_profile_account_marker(caller_uid, name, "proxy"))
    workspace_uid, workspace_gid = _create_account(
        provisional.workspace_user, pathlib.Path("/var/empty"),
        marker=_profile_account_marker(caller_uid, name, "workspace"))
    instance = _instance(name, caller_uid, runtime_sha, vm_uid=vm_uid, vm_gid=vm_gid,
                         workspace_uid=workspace_uid, workspace_gid=workspace_gid,
                         ssh_port=ssh_port,
                         proxy_uid=proxy_uid, proxy_gid=proxy_gid,
                         workspace_mode=workspace_mode)
    if instance != provisional:
        # Account IDs are not part of any derived path/unit identity.
        for field in ("name", "owner_uid", "runtime_sha", "vm_user", "proxy_user", "vm_unit",
                      "proxy_unit", "workspace_unit", "metrics_unit", "disk", "seed", "base_path",
                      "ssh_port", "proxy_port", "metrics_port"):
            if getattr(instance, field) != getattr(provisional, field):
                raise Refused("profile account allocation changed its derived identity")

    _mkdir(instance.state_root, mode=0o711)
    # Keep both writable credential directories root-only while root creates
    # their initial files; hand each directory to its final owner only after
    # all root writes are complete.
    _mkdir(instance.vm_state, mode=0o700)
    _mkdir(instance.client_state, mode=0o700)
    base_info = _ensure_base(instance, provision)
    if (base_info.get("sha256") != provision.IMAGE_SHA256
            or base_info.get("virtual_size") != provision.PROFILE_BASE_VIRTUAL_SIZE):
        raise Refused("approved profile base does not match the fixed v2 image contract")

    transaction_id = str(uuid.uuid4())
    generation = str(uuid.uuid4())
    mapping = {
        "schema_version": 2, "name": name, "owner_uid": caller_uid,
        "state": "installing",
        "transaction": {"schema_version": 2, "operation": "install",
                        "transaction_id": transaction_id, "phase": "preparing",
                        "mode": "fresh", "generation": generation},
        "runtime": {"sha": runtime_sha, "manifest_sha256": runtime_manifest,
                    "helper_api": PROFILE_CONTROL_API,
                    "runtime_api": runtime_api},
        "base": {"source_sha256": provision.IMAGE_SHA256,
                 "manifest_sha256": PROFILE_BASE_MANIFEST},
        "resources": {"cpus": 2, "memory_mib": 4096, "ssh_port": instance.ssh_port},
        "accounts": {
            "vm": {"name": instance.vm_user, "uid": vm_uid, "gid": vm_gid},
            "proxy": {"name": instance.proxy_user, "uid": proxy_uid, "gid": proxy_gid},
            "workspace": {"name": instance.workspace_user, "uid": workspace_uid, "gid": workspace_gid},
        },
        "units": {"vm": instance.vm_unit, "proxy": instance.proxy_unit,
                  "workspace": instance.workspace_unit, "metrics": instance.metrics_unit},
        "workspace": ({"kind": "guest-local"} if workspace_mode == "guest-local" else None),
        "provisioning": None,
    }
    core = _core()
    mapping_path = MAPPING_ROOT / name / "profile.json"
    core.atomic_write_mapping(mapping_path, mapping)
    _remove_profile_install_lock(name, install_lock_fd)
    mapping_info = os.lstat(mapping_path)

    _generate_key(instance.host_key, uid=vm_uid, gid=vm_gid,
                  label=f"little-mester-profile-{name}-host")
    _generate_key(instance.control_key, uid=caller_uid,
                  gid=pwd.getpwuid(caller_uid).pw_gid,
                  label=f"little-mester-profile-{name}-control")
    _seed_profile(instance, owner_uid=caller_uid, workspace_mode=workspace_mode)
    known = instance.known_hosts
    host_public = pathlib.Path(str(instance.host_key) + ".pub").read_text(encoding="ascii").strip()
    known.write_text(f"[127.0.0.1]:{instance.ssh_port} {host_public}\n", encoding="ascii")
    os.chown(known, caller_uid, pwd.getpwuid(caller_uid).pw_gid, follow_symlinks=False)
    os.chmod(known, 0o600, follow_symlinks=False)

    os.chown(instance.vm_state, vm_uid, vm_gid, follow_symlinks=False)
    os.chmod(instance.vm_state, 0o700, follow_symlinks=False)
    os.chown(instance.client_state, caller_uid, pwd.getpwuid(caller_uid).pw_gid,
             follow_symlinks=False)
    os.chmod(instance.client_state, 0o700, follow_symlinks=False)

    directory_fd = os.open(instance.vm_state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        disk_info = provision.create_profile_overlay(
            base_path=str(instance.base_path), base_sha256=provision.IMAGE_SHA256,
            base_virtual_size=provision.PROFILE_BASE_VIRTUAL_SIZE,
            directory_fd=directory_fd, directory_uid=vm_uid, directory_gid=vm_gid)
    finally:
        os.close(directory_fd)

    _write_units(instance)
    artifacts = {
        "disk": {"virtual_size": disk_info["virtual_size"],
                 "allocated_bytes": disk_info["allocated_bytes"]},
        "seed": _file_record(instance.seed, uid=vm_uid, gid=vm_gid, mode=0o600, digest=True),
        "host_private": _file_record(instance.host_key, uid=vm_uid, gid=vm_gid,
                                      mode=0o600, digest=False),
        "host_public": _file_record(pathlib.Path(str(instance.host_key) + ".pub"),
                                    uid=vm_uid, gid=vm_gid, mode=0o644, digest=True),
        "client_private": _file_record(instance.control_key, uid=caller_uid,
                                        gid=pwd.getpwuid(caller_uid).pw_gid,
                                        mode=0o600, digest=False),
        "client_public": _file_record(pathlib.Path(str(instance.control_key) + ".pub"),
                                      uid=caller_uid, gid=pwd.getpwuid(caller_uid).pw_gid,
                                      mode=0o644, digest=True),
        "known_hosts": _file_record(known, uid=caller_uid,
                                    gid=pwd.getpwuid(caller_uid).pw_gid,
                                    mode=0o600, digest=True),
    }
    mapping["state"] = "ready"
    mapping["transaction"] = None
    mapping["provisioning"] = {"generation": generation, "artifacts": artifacts}
    core.atomic_write_mapping(mapping_path, mapping,
                              expected_existing=(mapping_info.st_dev, mapping_info.st_ino))
    _ensure_runtime_dirs(instance)
    print(f"Installed named VM profile {name} pinned to {runtime_sha} "
          f"generation={generation}.")


def _load_profile(name: str, *, owner_uid: int | None = None,
                  verify_runtime: bool = True, require_ready: bool = True,
                  allow_blank_account_marker: bool = False,
                  create_runtime_lock: bool = True):
    """Resolve and optionally verify a pinned runtime; read-only callers never repair /run."""
    core = _core()
    mapping, instance = core.load_mapping(
        name, expected_owner_uid=owner_uid, require_ready=require_ready)
    if (_guest_local_workspace(mapping)
            and not _runtime_supports_guest_local(mapping["runtime"]["runtime_api"])):
        raise Refused("guest-local workspace requires a pinned runtime with guest-local support")
    if mapping["state"] != "removing":
        if allow_blank_account_marker:
            _verify_profile_accounts(mapping, allow_blank_marker=True)
        else:
            _verify_profile_accounts(mapping)
    expected_base_manifest = PROFILE_BASE_MANIFESTS.get(mapping["base"]["source_sha256"])
    if (expected_base_manifest is None
            or mapping["base"]["manifest_sha256"] != expected_base_manifest):
        raise Refused("profile mapping does not identify the fixed approved-base manifest")
    if verify_runtime:
        sha_fd = _take_sha_lock(mapping["runtime"]["sha"], exclusive=False,
                                create=create_runtime_lock)
        try:
            manifest = _runtime_manifest(mapping["runtime"]["sha"])
            if manifest != mapping["runtime"]["manifest_sha256"]:
                raise Refused("pinned profile runtime no longer matches its installed manifest")
        finally:
            os.close(sha_fd)
    return core, mapping, instance


def _verify_owner_ssh_artifacts(mapping: dict, instance) -> None:
    """Verify owner-private SSH material outside the capability-limited VM unit."""
    artifacts = mapping["provisioning"]["artifacts"]
    owner_uid = mapping["owner_uid"]
    owner = pwd.getpwuid(owner_uid)
    # The owner can already change these private-key bytes. A durable inode pin
    # only blocks atomic replacement, not in-place edits, and Linux st_dev can
    # change across a normal reboot. Keep the actual owner/mode/type/link checks.
    _require_regular(instance.control_key, uid=owner_uid, gid=owner.pw_gid, mode=0o600)
    _require_regular(pathlib.Path(str(instance.control_key) + ".pub"), uid=owner_uid,
                     gid=owner.pw_gid, mode=0o644,
                     digest=artifacts["client_public"]["sha256"])
    _require_regular(instance.known_hosts, uid=owner_uid, gid=owner.pw_gid, mode=0o600,
                     digest=artifacts["known_hosts"]["sha256"])


def _read_profile_auth_artifact(path: pathlib.Path, *, uid: int, gid: int, mode: int,
                                digest: str | None = None) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise Refused("profile browser-auth SSH material is unavailable") from error
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_gid != gid
                or stat.S_IMODE(info.st_mode) != mode or info.st_nlink != 1
                or not 1 <= info.st_size <= 65536):
            raise Refused("profile browser-auth SSH material has unsafe metadata")
        payload = bytearray()
        while block := os.read(fd, min(8192, 65537 - len(payload))):
            payload.extend(block)
            if len(payload) > 65536:
                raise Refused("profile browser-auth SSH material exceeds its fixed bound")
        if len(payload) != info.st_size:
            raise Refused("profile browser-auth SSH material changed while being read")
        if digest is not None and hashlib.sha256(payload).hexdigest() != digest:
            raise Refused("profile browser-auth known-host data differs from its mapping")
        try:
            current = os.stat(path, follow_symlinks=False)
        except OSError as error:
            raise Refused("profile browser-auth SSH material changed while being read") from error
        if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
            raise Refused("profile browser-auth SSH material changed while being read")
        return bytes(payload)
    finally:
        os.close(fd)


def _profile_browser_auth_cleanup_proved(
        run_fd: int, *, owner_uid: int, owner_gids: set[int]) -> bool:
    """Accept only the signed bridge's complete, private shutdown proof."""
    try:
        fd = os.open("proof_file", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                     dir_fd=run_fd)
    except OSError:
        return False
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner_uid
                or info.st_gid not in owner_gids or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 1 or info.st_size > 4096):
            return False
        payload = bytearray()
        while block := os.read(fd, 1024):
            payload.extend(block)
            if len(payload) > 4096:
                return False
    except OSError:
        return False
    finally:
        os.close(fd)
    try:
        proof = json.loads(bytes(payload), object_pairs_hook=_reject_duplicate_pairs)
    except (UnicodeError, json.JSONDecodeError, Refused):
        return False
    fields = {
        "version": 1,
        "ssh_stopped": True,
        "control_socket_absent": True,
        "listener_verified_closed": True,
        "cleanup_complete": True,
    }
    if type(proof) is not dict or set(proof) != set(fields):
        return False
    if any(type(proof.get(key)) is not type(value) or proof.get(key) != value
           for key, value in fields.items()):
        return False
    try:
        os.stat("ssh_identity", dir_fd=run_fd, follow_symlinks=False)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return False


def _profile_browser_auth_owner_gids(owner: pwd.struct_passwd) -> set[int]:
    """Accept private bridge artifacts under the account or invoking sudo GID."""
    gids = {owner.pw_gid}
    raw_gid = os.environ.get("SUDO_GID", "")
    if raw_gid:
        if not re.fullmatch(r"(?:0|[1-9][0-9]{0,9})", raw_gid):
            raise Refused("profile browser-auth invoking group is malformed")
        gid = int(raw_gid)
        if gid >= 2**32 - 1:
            raise Refused("profile browser-auth invoking group is out of range")
        gids.add(gid)
    return gids


def _profile_browser_auth(mapping: dict, instance) -> int:
    """Stage pinned SSH material, then lease the profile while the owner runs auth.

    The fixed helper never enters the desktop session. It writes one bounded
    handoff record, waits for the owner to start/finish the shared bridge, and
    retains the profile/runtime locks until it can verify cleanup.
    """
    owner_uid = mapping["owner_uid"]
    owner = pwd.getpwuid(owner_uid)
    owner_gids = _profile_browser_auth_owner_gids(owner)
    runtime = PROFILE_USER_RUNTIME_ROOT / str(owner_uid)
    _check_protected_ancestry(runtime.parent)
    runtime_info = _safe_root_dir(runtime, uid=owner_uid, gid=owner.pw_gid, mode=0o700)
    runtime_fd = os.open(runtime, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    if (os.fstat(runtime_fd).st_dev, os.fstat(runtime_fd).st_ino) != (
            runtime_info.st_dev, runtime_info.st_ino):
        os.close(runtime_fd)
        raise Refused("profile browser-auth runtime directory changed while opening")

    nonce = secrets.token_hex(12)
    run_name = f"a-{nonce}"
    control_name = f"lmv3-{run_name}"
    run_dir = runtime / run_name
    control_dir = runtime / control_name
    socket_path = control_dir / "auth-control.sock"
    if len(os.fsencode(socket_path)) >= 100:
        os.close(runtime_fd)
        raise Refused("private SSH auth control socket path exceeds the fixed OpenSSH bound")
    created: list[tuple[str, int, tuple[int, int]]] = []
    run_fd = control_fd = None
    bridge_invoked = False
    result = 0
    saved_handlers = {}
    try:
        for name in (run_name, control_name):
            try:
                os.mkdir(name, 0o700, dir_fd=runtime_fd)
            except OSError as error:
                raise Refused("profile browser-auth private directory could not be created") from error
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                         dir_fd=runtime_fd)
            try:
                os.fchown(fd, owner_uid, owner.pw_gid)
                os.fchmod(fd, 0o700)
                info = os.fstat(fd)
                if (not stat.S_ISDIR(info.st_mode) or info.st_uid != owner_uid
                        or info.st_gid != owner.pw_gid or stat.S_IMODE(info.st_mode) != 0o700):
                    raise Refused("profile browser-auth private directory has unsafe metadata")
                created.append((name, fd, (info.st_dev, info.st_ino)))
            except BaseException:
                os.close(fd)
                raise
        run_fd = created[0][1]
        control_fd = created[1][1]
        artifacts = mapping["provisioning"]["artifacts"]
        known_record = artifacts["known_hosts"]
        identity = _read_profile_auth_artifact(
            instance.control_key, uid=owner_uid, gid=owner.pw_gid, mode=0o600)
        known_hosts = _read_profile_auth_artifact(
            instance.known_hosts, uid=owner_uid, gid=owner.pw_gid, mode=0o600,
            digest=known_record["sha256"])
        for name, payload in (("identity_file", identity), ("known_hosts", known_hosts)):
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                         | os.O_CLOEXEC, 0o600, dir_fd=run_fd)
            try:
                os.fchown(fd, owner_uid, owner.pw_gid)
                os.fchmod(fd, 0o600)
                view = memoryview(payload)
                while view:
                    written = os.write(fd, view)
                    if written <= 0:
                        raise Refused("profile browser-auth credential staging made no progress")
                    view = view[written:]
                os.fsync(fd)
            finally:
                os.close(fd)
        os.fsync(run_fd)

        # Authenticate the exact shared bridge and callback asset before the
        # owner imports them. The maintenance lease below prevents a signed
        # update from changing these files until the owner finishes.
        manifest = _verify_control_manifest(required=True)
        if manifest is None:
            raise Refused("signed shared browser-auth assets are unavailable")
        helper_paths = {
            "browser-auth-session.py": _lib_path("browser-auth-session.py"),
            "callback-listener.py": _lib_path("callback-listener.py"),
        }
        asset_records = {}
        for name, path in helper_paths.items():
            identity_record = manifest["assets"].get(str(path))
            if (not isinstance(identity_record, dict)
                    or set(identity_record) != {"mode", "size", "sha256"}
                    or identity_record["mode"] != 0o644
                    or type(identity_record["size"]) is not int
                    or not isinstance(identity_record["sha256"], str)
                    or re.fullmatch(r"[0-9a-f]{64}", identity_record["sha256"]) is None):
                raise Refused("signed browser-auth asset identity is malformed")
            asset_records[name] = {
                "size": identity_record["size"],
                "sha256": identity_record["sha256"],
            }

        # A single byte is the explicit handoff. EOF before it means the
        # owner rejected the response and no bridge was started, so staged
        # files can be removed without a bridge cleanup proof.
        for watched in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            saved_handlers[watched] = signal.signal(watched, signal.SIG_IGN)
        print(json.dumps({
            "schema_version": 1,
            "run_name": run_name,
            "ssh_port": instance.ssh_port,
            "assets": asset_records,
        }, sort_keys=True, separators=(",", ":")), flush=True)
        while True:
            try:
                handoff = os.read(0, 1)
                break
            except InterruptedError:
                continue
        if handoff:
            if handoff != b"\x01":
                raise Refused("profile browser-auth owner handoff is malformed")
            bridge_invoked = True
            while True:
                try:
                    trailing = os.read(0, 1)
                    break
                except InterruptedError:
                    continue
            if trailing:
                raise Refused("profile browser-auth owner channel has unexpected data")
    finally:
        cleanup_error = None
        cleanup_proved = False
        if run_fd is not None:
            if bridge_invoked:
                cleanup_proved = _profile_browser_auth_cleanup_proved(
                    run_fd, owner_uid=owner_uid, owner_gids=owner_gids)
                if cleanup_proved and control_fd is not None:
                    try:
                        cleanup_proved = not os.listdir(control_fd)
                    except OSError:
                        cleanup_proved = False
                if not cleanup_proved:
                    cleanup_error = Refused(
                        "profile browser-auth cleanup could not be proved; preserving private evidence")
            else:
                cleanup_proved = True
            if cleanup_proved:
                expected = {"identity_file", "known_hosts", "ssh_identity",
                            "callback_port_file", "proof_file"}
                names: set[str] | None
                try:
                    names = set(os.listdir(run_fd))
                except OSError:
                    names = None
                if names is None or names - expected:
                    cleanup_error = Refused(
                        "profile browser-auth cleanup found unexpected private evidence")
                    cleanup_proved = False
                else:
                    checked = []
                    for name in sorted(names):
                        try:
                            info = os.stat(name, dir_fd=run_fd, follow_symlinks=False)
                        except OSError:
                            cleanup_error = Refused(
                                "profile browser-auth temporary artifact changed; preserving evidence")
                            cleanup_proved = False
                            break
                        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner_uid
                                or info.st_gid not in owner_gids
                                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                            cleanup_error = Refused(
                                "profile browser-auth temporary artifact is unsafe; preserving it")
                            cleanup_proved = False
                            break
                        checked.append((name, info.st_dev, info.st_ino))
                    if cleanup_proved:
                        for name, device, inode in checked:
                            try:
                                current = os.stat(name, dir_fd=run_fd, follow_symlinks=False)
                                if ((current.st_dev, current.st_ino) != (device, inode)
                                        or not stat.S_ISREG(current.st_mode)):
                                    raise OSError("temporary artifact changed")
                                os.unlink(name, dir_fd=run_fd)
                            except OSError:
                                cleanup_error = Refused(
                                    "profile browser-auth temporary artifact changed; preserving evidence")
                                cleanup_proved = False
                                break
            if cleanup_proved:
                try:
                    if os.listdir(run_fd):
                        cleanup_error = Refused(
                            "profile browser-auth cleanup left unexpected private evidence")
                except OSError:
                    cleanup_error = Refused(
                        "profile browser-auth private evidence could not be inspected")
        if control_fd is not None and os.listdir(control_fd):
            cleanup_error = cleanup_error or Refused(
                "profile browser-auth cleanup left unexpected SSH control evidence")
        for name, fd, directory_identity in reversed(created):
            try:
                opened = os.fstat(fd)
                current = os.stat(name, dir_fd=runtime_fd, follow_symlinks=False)
                if ((opened.st_dev, opened.st_ino) != directory_identity
                        or (current.st_dev, current.st_ino) != directory_identity
                        or not stat.S_ISDIR(current.st_mode)
                        or current.st_uid != owner_uid or current.st_gid != owner.pw_gid
                        or stat.S_IMODE(current.st_mode) != 0o700):
                    cleanup_error = cleanup_error or Refused(
                        "profile browser-auth private directory changed; preserving evidence")
                elif not bridge_invoked and not os.listdir(fd):
                    os.rmdir(name, dir_fd=runtime_fd)
                    os.fsync(runtime_fd)
                elif cleanup_proved and not os.listdir(fd):
                    os.rmdir(name, dir_fd=runtime_fd)
                    os.fsync(runtime_fd)
                else:
                    cleanup_error = cleanup_error or Refused(
                        "profile browser-auth cleanup left unexpected private evidence")
            except OSError as error:
                cleanup_error = cleanup_error or Refused(
                    "profile browser-auth cleanup could not verify private evidence")
            finally:
                os.close(fd)
        os.close(runtime_fd)
        for watched, handler in saved_handlers.items():
            signal.signal(watched, handler)
        if cleanup_error is not None:
            raise cleanup_error
    return result


def _ensure_runtime_dirs(instance) -> None:
    def ensure(path: pathlib.Path, *, uid: int = 0, gid: int = 0, mode: int) -> None:
        if path.exists() or path.is_symlink():
            _safe_root_dir(path, uid=uid, gid=gid, mode=mode)
            return
        try:
            _mkdir(path, uid=uid, gid=gid, mode=mode)
        except Refused:
            # Multiple fixed dependencies may initialize this exact runtime
            # tree concurrently after /run was recreated. Adopt only a path
            # whose full metadata revalidates under the production checker;
            # allow the winning creator to finish chown/chmod first.
            if not (path.exists() or path.is_symlink()):
                raise
            for attempt in range(50):
                try:
                    _safe_root_dir(path, uid=uid, gid=gid, mode=mode)
                    return
                except Refused:
                    if not (path.exists() or path.is_symlink()) or attempt == 49:
                        raise
                    time.sleep(0.01)

    ensure(RUNTIME_ROOT, mode=0o755)
    profile_runtime = RUNTIME_ROOT / instance.name
    ensure(profile_runtime, mode=0o711)
    for path, username in ((instance.qmp_runtime, instance.vm_user),
                           (instance.proxy_runtime, instance.proxy_user)):
        user = pwd.getpwnam(username)
        ensure(path, uid=user.pw_uid, gid=user.pw_gid, mode=0o700)
    if getattr(instance, "workspace_mode", "host-assigned") != "guest-local":
        _ensure_workspace_runtime_dir(instance)
    owner = pwd.getpwuid(instance.owner_uid)
    readiness_runtime = _profile_readiness_runtime(instance)
    ensure(readiness_runtime, uid=owner.pw_uid, gid=owner.pw_gid, mode=0o700)


def _ensure_workspace_runtime_dir(instance) -> None:
    """Keep socket staging on a root-controlled mount with the public endpoint."""
    path = instance.workspace_runtime
    control_gid = grp.getgrnam("lm-vm-control").gr_gid
    owner = pwd.getpwuid(instance.owner_uid)
    try:
        vm = pwd.getpwnam(instance.vm_user)
    except (AttributeError, KeyError) as error:
        raise Refused("profile VM account is unavailable for workspace socket access") from error
    if (vm.pw_uid != instance.vm_uid or vm.pw_gid != instance.vm_gid
            or vm.pw_uid == 0):
        raise Refused("profile VM account differs from its protected workspace identity")
    wanted = (0, control_gid, 0o750)
    legacy = (owner.pw_uid, instance.vm_gid, 0o2710)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        _mkdir(path, uid=wanted[0], gid=wanted[1], mode=wanted[2])
        _safe_root_dir(path, uid=wanted[0], gid=wanted[1], mode=wanted[2])
        _ensure_profile_vm_socket_traverse(path, vm_uid=vm.pw_uid,
                                           control_gid=control_gid)
        return
    observed = (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))
    if observed == wanted:
        _safe_root_dir(path, uid=wanted[0], gid=wanted[1], mode=wanted[2])
        _ensure_profile_vm_socket_traverse(path, vm_uid=vm.pw_uid,
                                           control_gid=control_gid)
        return
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or observed != legacy):
        raise Refused("profile workspace runtime directory has unsafe identity or mode")

    # Older profile helpers made this directory owner-writable. The parent is
    # root-controlled and the exact directory inode is retained while its
    # metadata is migrated, so no path replacement or contents are discarded.
    _safe_root_dir(path.parent, mode=0o711)
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        opened = os.fstat(fd)
        if ((opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)
                or not stat.S_ISDIR(opened.st_mode)
                or (opened.st_uid, opened.st_gid, stat.S_IMODE(opened.st_mode)) != legacy):
            raise Refused("profile workspace runtime directory changed during migration")
        os.fchown(fd, wanted[0], wanted[1])
        os.fchmod(fd, wanted[2])
        verified = os.fstat(fd)
        current = os.lstat(path)
        if ((verified.st_dev, verified.st_ino) != (info.st_dev, info.st_ino)
                or (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino)
                or (verified.st_uid, verified.st_gid, stat.S_IMODE(verified.st_mode)) != wanted
                or (current.st_uid, current.st_gid, stat.S_IMODE(current.st_mode)) != wanted):
            raise Refused("profile workspace runtime directory migration did not verify")
    finally:
        os.close(fd)
    _ensure_profile_vm_socket_traverse(path, vm_uid=vm.pw_uid,
                                       control_gid=control_gid)


def _profile_vm_socket_traverse_acl(vm_uid: int) -> bytes:
    """Return the exact POSIX ACL granting one VM UID search-only access."""
    if type(vm_uid) is not int or not 0 < vm_uid < 2**32 - 1:
        raise Refused("profile VM UID is invalid for workspace socket access")
    undefined = 0xFFFFFFFF
    entries = (
        (0x01, 0x07, undefined),  # ACL_USER_OBJ: root retains directory control.
        (0x02, 0x01, vm_uid),     # ACL_USER: the fixed VM may search, not list/write.
        (0x04, 0x05, undefined),  # ACL_GROUP_OBJ: preserve lm-vm-control access.
        (0x10, 0x05, undefined),  # ACL_MASK: retain the existing group-class mode 0750.
        (0x20, 0x00, undefined),  # ACL_OTHER: no access.
    )
    return struct.pack("<I", 2) + b"".join(
        struct.pack("<HHI", tag, permissions, identifier)
        for tag, permissions, identifier in entries)


def _ensure_profile_vm_socket_traverse(path: pathlib.Path, *, vm_uid: int,
                                       control_gid: int) -> None:
    """Grant only the fixed VM UID search access without changing mode/owner."""
    access_acl = "system.posix_acl_access"
    default_acl = "system.posix_acl_default"
    expected_acl = _profile_vm_socket_traverse_acl(vm_uid)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise Refused("profile workspace runtime directory cannot be opened for ACL setup") from error
    try:
        before = os.fstat(fd)
        if (not stat.S_ISDIR(before.st_mode) or before.st_uid != 0
                or before.st_gid != control_gid or stat.S_IMODE(before.st_mode) != 0o750):
            raise Refused("profile workspace runtime directory changed before ACL setup")

        def read_acl(name: str) -> bytes | None:
            try:
                return os.getxattr(fd, name)
            except OSError as error:
                if error.errno in (errno.ENODATA, getattr(errno, "ENOATTR", errno.ENODATA)):
                    return None
                raise Refused(
                    f"profile workspace runtime {name.removeprefix('system.posix_acl_')} ACL "
                    f"cannot be inspected (errno={error.errno})") from error

        if read_acl(default_acl) is not None:
            raise Refused("profile workspace runtime directory has an unexpected default ACL")
        observed_acl = read_acl(access_acl)
        if observed_acl is None:
            try:
                os.setxattr(fd, access_acl, expected_acl)
            except OSError as error:
                raise Refused(
                    f"profile workspace runtime directory cannot grant scoped VM search "
                    f"access (errno={error.errno})") from error
        elif observed_acl != expected_acl:
            raise Refused("profile workspace runtime directory has an unexpected access ACL")

        after = os.fstat(fd)
        current = os.lstat(path)
        if ((after.st_dev, after.st_ino) != (before.st_dev, before.st_ino)
                or (current.st_dev, current.st_ino) != (before.st_dev, before.st_ino)
                or not stat.S_ISDIR(after.st_mode) or not stat.S_ISDIR(current.st_mode)
                or (after.st_uid, after.st_gid, stat.S_IMODE(after.st_mode))
                != (0, control_gid, 0o750)
                or (current.st_uid, current.st_gid, stat.S_IMODE(current.st_mode))
                != (0, control_gid, 0o750)
                or read_acl(access_acl) != expected_acl or read_acl(default_acl) is not None):
            raise Refused("profile workspace runtime directory ACL or metadata did not verify")
    finally:
        os.close(fd)


def _profile_readiness_runtime(instance) -> pathlib.Path:
    """Profile-private /run directory for short-lived readiness credentials."""
    return instance.qmp_runtime.parent / "readiness"


def _read_profile_ssh_artifact(path: pathlib.Path, *, uid: int, gid: int, limit: int,
                               expected_digest: str | None = None) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise Refused(f"profile SSH credential is unavailable: {path.name}") from error
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_gid != gid
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or info.st_size < 0 or info.st_size > limit):
            raise Refused(f"profile SSH credential metadata or size is unsafe: {path.name}")
        data = bytearray()
        while block := os.read(fd, min(4096, limit + 1 - len(data))):
            data.extend(block)
            if len(data) > limit:
                raise Refused(f"profile SSH credential exceeds its fixed bound: {path.name}")
        if expected_digest is not None and hashlib.sha256(data).hexdigest() != expected_digest:
            raise Refused(f"profile SSH credential digest differs from its protected mapping: {path.name}")
        try:
            current = os.stat(path, follow_symlinks=False)
        except OSError as error:
            raise Refused(f"profile SSH credential changed while being read: {path.name}") from error
        if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
            raise Refused(f"profile SSH credential changed while being read: {path.name}")
        return bytes(data)
    finally:
        os.close(fd)


def _write_readiness_credential(path: pathlib.Path, payload: bytes, *, uid: int,
                                gid: int) -> None:
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600)
    except OSError as error:
        raise Refused(f"preserving pre-existing readiness credential: {path.name}") from error
    try:
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise Refused("readiness credential write made no progress")
            view = view[written:]
        os.fchown(fd, uid, gid)
        os.fchmod(fd, 0o600)
        os.fsync(fd)
    finally:
        os.close(fd)


def _prepare_guest_readiness_credentials(instance, mapping: dict) -> None:
    owner_uid = mapping["owner_uid"]
    owner = pwd.getpwuid(owner_uid)
    runtime = _profile_readiness_runtime(instance)
    _safe_root_dir(runtime, uid=owner_uid, gid=owner.pw_gid, mode=0o700)
    if os.listdir(runtime):
        raise Refused("preserving pre-existing profile readiness credential evidence")
    artifacts = mapping["provisioning"]["artifacts"]
    known_hosts = artifacts["known_hosts"]
    identity_data = _read_profile_ssh_artifact(
        instance.control_key, uid=owner_uid, gid=owner.pw_gid, limit=16 * 1024)
    known_data = _read_profile_ssh_artifact(
        instance.known_hosts, uid=owner_uid, gid=owner.pw_gid,
        limit=4096, expected_digest=known_hosts["sha256"])
    try:
        _write_readiness_credential(runtime / "identity", identity_data,
                                    uid=owner_uid, gid=owner.pw_gid)
        _write_readiness_credential(runtime / "known_hosts", known_data,
                                    uid=owner_uid, gid=owner.pw_gid)
        directory_fd = os.open(runtime, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except BaseException:
        _remove_readiness_credentials(runtime, expected_uid=owner_uid, expected_gid=owner.pw_gid)
        raise


def _remove_readiness_credentials(runtime: pathlib.Path, *, expected_uid: int,
                                  expected_gid: int) -> None:
    try:
        _safe_root_dir(runtime, uid=expected_uid, gid=expected_gid, mode=0o700)
        names = set(os.listdir(runtime))
    except FileNotFoundError:
        return
    if names - {"identity", "known_hosts"}:
        raise Refused("preserving unexpected profile readiness runtime evidence")
    for name in ("identity", "known_hosts"):
        path = runtime / name
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            continue
        if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != expected_uid or info.st_gid != expected_gid
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise Refused("preserving changed profile readiness credential evidence")
        os.unlink(path)


def _proxy_port_ready(instance, lifecycle) -> None:
    path = instance.proxy_port_file
    try:
        raw = _read_bounded(path, uid=pwd.getpwnam(instance.proxy_user).pw_uid,
                            mode=0o600, limit=16)
        value = raw.decode("ascii")
    except (UnicodeError, OSError, Refused) as error:
        raise Refused("profile restricted egress proxy has not published its listener") from error
    if value != f"{instance.proxy_port}\n":
        raise Refused("profile restricted egress proxy listener differs from its derived port")
    _proxy_listener_ready(instance, lifecycle)


def _proxy_listener_ready(instance, lifecycle) -> None:
    try:
        lifecycle.read_proxy_port(instance.proxy_port)
    except (OSError, lifecycle.Refused) as error:
        raise Refused("profile restricted egress proxy is not accepting connections") from error


def _wait_proxy_ready(instance, lifecycle, *, check_port_file: bool = True) -> None:
    deadline = time.monotonic() + 10.0
    probe = _proxy_port_ready if check_port_file else _proxy_listener_ready
    while time.monotonic() < deadline:
        try:
            probe(instance, lifecycle)
            return
        except Refused:
            time.sleep(0.1)
    raise Refused("profile restricted egress proxy did not become ready within its fixed bound")


def _drop_privileges(user: pwd.struct_passwd, supplementary: list[int]) -> None:
    os.setgroups(sorted(set(supplementary)))
    os.setgid(user.pw_gid)
    os.setuid(user.pw_uid)
    libc = __import__("ctypes").CDLL(None, use_errno=True)
    if libc.prctl(38, 1, 0, 0, 0) != 0:
        raise Refused("profile service could not set no_new_privs after identity drop")


def _inherited_interactive_terminal_fd() -> int:
    """Require the invocation's inherited stdio to be one foreground terminal."""
    descriptors = (0, 1, 2)
    if not all(os.isatty(fd) for fd in descriptors):
        raise Refused("profile SSH/TUI requires inherited terminal stdin, stdout, and stderr")
    try:
        identities = []
        for fd in descriptors:
            info = os.fstat(fd)
            identities.append((info.st_dev, info.st_ino, info.st_rdev))
        foreground = os.tcgetpgrp(0)
    except OSError as error:
        raise Refused("profile SSH/TUI inherited terminal is unavailable") from error
    if len(set(identities)) != 1 or foreground != os.getpgrp():
        raise Refused("profile SSH/TUI requires one inherited foreground terminal")
    return 0


def _profile_runtime_artifacts(instance, artifacts: dict) -> dict:
    """Add transient live identities for compatibility with pinned launchers.

    Older immutable profile runtimes require device/inode fields when opening
    QEMU assets. Derive those values as the VM service user for this launch
    only; never write them back to the protected mapping. Owner-private browser
    authentication files are not QEMU assets and are not opened here.
    """
    paths = {
        "disk": instance.disk,
        "seed": instance.seed,
        "host_private": instance.host_key,
        "host_public": pathlib.Path(str(instance.host_key) + ".pub"),
    }
    expected_artifacts = {
        "disk", "seed", "host_private", "host_public",
        "client_private", "client_public", "known_hosts",
    }
    if type(artifacts) is not dict or set(artifacts) != expected_artifacts:
        raise Refused("profile provisioning artifact inventory is malformed")
    result = {}
    for name, record in artifacts.items():
        if type(record) is not dict:
            raise Refused(f"profile artifact record is malformed: {name}")
        result[name] = dict(record)

    service_uid = instance.vm_uid
    service_gid = instance.vm_gid
    if (type(service_uid) is not int or service_uid <= 0
            or type(service_gid) is not int or service_gid < 0 or os.geteuid() != 0):
        raise Refused("profile QEMU service identity is invalid for launch preparation")
    original_euid = os.geteuid()
    original_egid = os.getegid()
    try:
        os.setegid(service_gid)
        os.seteuid(service_uid)
        for name, path in paths.items():
            try:
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            except OSError as error:
                raise Refused(f"profile artifact is unavailable for launch: {name}") from error
            try:
                info = os.fstat(fd)
                current = os.stat(path, follow_symlinks=False)
                opened_path = os.readlink(f"/proc/self/fd/{fd}")
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                        or (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino)
                        or opened_path != str(path)):
                    raise Refused(
                        f"profile artifact path changed while preparing launch: {name}")
                result[name].update(device=info.st_dev, inode=info.st_ino)
            except OSError as error:
                raise Refused(
                    f"profile artifact path changed while preparing launch: {name}") from error
            finally:
                os.close(fd)
    finally:
        try:
            os.seteuid(original_euid)
        finally:
            os.setegid(original_egid)
    return result


def _service_qemu(name: str) -> None:
    if os.geteuid() != 0:
        raise Refused("profile QEMU service entrypoint must be invoked by its fixed systemd unit")
    maintenance_fd = _take_maintenance_lock(exclusive=False)
    code_lock_fd = None
    sha_lock_fd = None
    try:
        code_lock_fd = _take_code_lock()
        _core, mapping, instance = _load_profile(name, verify_runtime=False)
        if _profile_update_is_pending_for_vm_service(instance):
            raise Refused("profile QEMU startup is blocked by a pending managed-component update")
        sha_lock_fd = _take_sha_lock(mapping["runtime"]["sha"], exclusive=False, create=True)
        manifest = _runtime_manifest(mapping["runtime"]["sha"])
        if manifest != mapping["runtime"]["manifest_sha256"]:
            raise Refused("pinned profile runtime no longer matches its installed manifest")
        with _provision(
                instance,
                expected_manifest_sha256=mapping["runtime"]["manifest_sha256"],
                base_sha256=mapping["base"]["source_sha256"]):
            _verify_unit_bytes(instance.vm_unit, _expected_unit_text(instance, role="vm"))
            _verify_unit_bytes(instance.proxy_unit, _expected_unit_text(instance, role="proxy"))
            _verify_unit_bytes(instance.workspace_unit,
                               _expected_unit_text(instance, role="workspace"))
            _verify_unit_bytes(instance.metrics_unit,
                               _expected_unit_text(instance, role="metrics"))
            if mapping["workspace"] is None:
                raise Refused("named profile QEMU has no assigned workspace")
            _verify_profile_workspace_configuration(instance, mapping)
            _ensure_runtime_dirs(instance)
            lifecycle = _system_vm(instance)
            runtime_artifacts = _profile_runtime_artifacts(
                instance, mapping["provisioning"]["artifacts"])
            # The verified provisioner module is in sys.modules under this
            # SHA-specific name before system-vm drops to the VM identity.
            # Keep both shared SHA leases open through descriptor validation.
            os.set_inheritable(maintenance_fd, True)
            os.set_inheritable(sha_lock_fd, True)
            try:
                # This fixed helper is shared across pinned profile runtimes;
                # set the QMP socket umask here so even older immutable
                # system-vm launchers create a private socket.
                os.umask(0o077)
                lifecycle.exec_qemu(
                    instance, lock_fd=code_lock_fd,
                    profile_artifacts=runtime_artifacts)
            except lifecycle.Refused as error:
                raise Refused(str(error)) from error
    except BaseException:
        if code_lock_fd is not None:
            os.close(code_lock_fd)
        if sha_lock_fd is not None:
            os.close(sha_lock_fd)
        os.close(maintenance_fd)
        raise


def _service_guest_ready(name: str, pid_text: str) -> None:
    """Run the bounded guest gate for this exact named-profile MainPID."""
    if os.geteuid() != 0 or not re.fullmatch(r"[1-9][0-9]{0,8}", pid_text):
        raise Refused("invalid fixed profile readiness request")
    _core, mapping, instance = _load_profile(name, verify_runtime=False)
    _verify_unit_bytes(instance.vm_unit, _expected_unit_text(instance, role="vm"))
    owner_uid = mapping["owner_uid"]
    owner = pwd.getpwuid(owner_uid)
    readiness_runtime = _profile_readiness_runtime(instance)
    ssh_options = {
        "ssh_port": instance.ssh_port,
        "identity_file": readiness_runtime / "identity",
        "known_hosts": readiness_runtime / "known_hosts",
        "expected_identity_uid": owner_uid,
        "runtime_directory": readiness_runtime,
        "expected_runtime_uid": owner_uid,
    }
    with _system_vm_lease(instance, mapping) as lifecycle:
        pidfd: int | None = None
        try:
            pidfd = lifecycle._open_qemu_readiness_pidfd(
                int(pid_text), expected_uid=None)
            # $MAINPID is supplied by this fixed unit, whose ExecStart validated
            # and launched the QEMU binary. Bind liveness to that pidfd, then drop
            # to the enrolled owner before opening the staged SSH identity.
            os.environ.clear()
            os.environ.update({"PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                               "HOME": owner.pw_dir, "LANG": "C", "LC_ALL": "C"})
            _drop_privileges(owner, [])
            _safe_root_dir(readiness_runtime, uid=owner_uid, gid=owner.pw_gid, mode=0o700)
            _require_regular(ssh_options["identity_file"], uid=owner_uid,
                             gid=owner.pw_gid, mode=0o600)
            _require_regular(ssh_options["known_hosts"], uid=owner_uid,
                             gid=owner.pw_gid, mode=0o600)
            lifecycle._ensure_guest_ready(
                qemu_pidfd=pidfd, expected_qemu_uid=None,
                guest_ssh_options=ssh_options,
                workspace_path=("/home/mester/workspace"
                                if _guest_local_workspace(mapping) else "/workspace"),
                verify_workspace_mount=not _guest_local_workspace(mapping),
                **({"include_metrics_plugin": True}
                   if _guest_local_workspace(mapping) else {}),
                timeout_seconds=lifecycle.SSH_READY_TIMEOUT)
        except lifecycle.Refused as error:
            raise Refused(str(error)) from error
        finally:
            try:
                _remove_readiness_credentials(
                    readiness_runtime, expected_uid=owner_uid, expected_gid=owner.pw_gid)
            finally:
                if pidfd is not None:
                    os.close(pidfd)


def _validate_profile_qmp_socket_stat(info, *, service_uid: int, service_gid: int):
    policy = _core()._instance_policy()
    try:
        return policy.validate_qmp_socket_stat(
            info, uid=service_uid, gid=service_gid)
    except policy.InvalidInstance as error:
        raise Refused(str(error)) from error


def _service_qmp_stop(name: str, pid_text: str) -> None:
    if os.geteuid() != 0 or not re.fullmatch(r"[1-9][0-9]{0,8}", pid_text):
        raise Refused("invalid fixed profile QMP stop request")
    _core, mapping, instance = _load_profile(name, verify_runtime=False)
    _verify_unit_bytes(instance.vm_unit, _expected_unit_text(instance, role="vm"))
    policy = _core._instance_policy()
    vm_user = pwd.getpwuid(mapping["accounts"]["vm"]["uid"])
    _drop_privileges(vm_user, [])
    try:
        policy.qmp_powerdown_and_wait(
            int(pid_text), timeout_seconds=QMP_STOP_SECONDS,
            qmp_runtime=instance.qmp_runtime, qmp_socket_path=instance.qmp_socket,
            service_uid=mapping["accounts"]["vm"]["uid"],
            service_gid=mapping["accounts"]["vm"]["gid"])
    except policy.InvalidInstance as error:
        raise Refused(str(error)) from error


def _service_qmp_status(name: str, pid_text: str) -> None:
    """Emit only the fixed, allowlisted QMP status fields for CI diagnostics."""
    if os.geteuid() != 0 or not re.fullmatch(r"[1-9][0-9]{0,8}", pid_text):
        raise Refused("invalid fixed profile QMP observation request")
    _core, mapping, instance = _load_profile(name, verify_runtime=False)
    _verify_unit_bytes(instance.vm_unit, _expected_unit_text(instance, role="vm"))
    policy = _core._instance_policy()
    try:
        observation = policy.qmp_query_status(
            int(pid_text), qmp_runtime=instance.qmp_runtime,
            qmp_socket_path=instance.qmp_socket,
            service_uid=mapping["accounts"]["vm"]["uid"],
            service_gid=mapping["accounts"]["vm"]["gid"], timeout_seconds=2.0)
    except policy.InvalidInstance as error:
        raise Refused(str(error)) from error
    print("profile_qmp_status=" + json.dumps(observation, sort_keys=True,
                                             separators=(",", ":")), flush=True)


def _service_metrics(name: str) -> None:
    if os.geteuid() != 0:
        raise Refused("profile metrics entrypoint must be invoked by its fixed systemd unit")
    maintenance_fd = _take_maintenance_lock(exclusive=False)
    code_lock_fd = None
    sha_lock_fd = None
    try:
        code_lock_fd = _take_code_lock()
        _core, mapping, instance = _load_profile(name, verify_runtime=False)
        sha_lock_fd = _take_sha_lock(mapping["runtime"]["sha"], exclusive=False, create=True)
        if _runtime_manifest(mapping["runtime"]["sha"]) != mapping["runtime"]["manifest_sha256"]:
            raise Refused("pinned profile runtime no longer matches its installed manifest")
        _verify_unit_bytes(instance.metrics_unit, _expected_unit_text(instance, role="metrics"))
        if CODE_MARKER.exists() or CODE_MARKER.is_symlink():
            raise Refused("profile metrics start is blocked by an incomplete fixed-code update")
        _ensure_runtime_dirs(instance)
        _cleanup_metrics_socket(instance)
        lifecycle = _system_vm(instance)
        os.set_inheritable(maintenance_fd, True)
        os.set_inheritable(sha_lock_fd, True)
        try:
            lifecycle.exec_metrics(instance, lock_fd=code_lock_fd)
        except lifecycle.Refused as error:
            raise Refused(str(error)) from error
    except BaseException:
        if code_lock_fd is not None:
            os.close(code_lock_fd)
        if sha_lock_fd is not None:
            os.close(sha_lock_fd)
        os.close(maintenance_fd)
        raise


def _service_metrics_ready(name: str) -> None:
    """Wait for and validate the exact metrics endpoint before VM startup."""
    if os.geteuid() != 0:
        raise Refused("profile metrics readiness helper must be root-invoked")
    _core, mapping, instance = _load_profile(name, verify_runtime=False)
    _verify_unit_bytes(instance.metrics_unit, _expected_unit_text(instance, role="metrics"))
    with _system_vm_lease(instance, mapping) as lifecycle:
        try:
            lifecycle.metrics_ready(instance, root_inspection=True)
        except lifecycle.Refused as error:
            raise Refused(str(error)) from error


def _cleanup_workspace_socket(instance, *, deadline: float | None = None) -> None:
    if instance.workspace_path is None:
        return
    _stop_deadline_remaining(deadline, action="profile workspace artifact cleanup")
    owner = pwd.getpwuid(instance.owner_uid)
    path = instance.workspace_socket
    if path.parent != instance.workspace_runtime:
        raise Refused("profile workspace socket path differs from its fixed runtime directory")
    try:
        directory_fd = os.open(
            instance.workspace_runtime,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise Refused("profile workspace runtime directory is unavailable") from error
    pid_name = path.name + ".pid"
    pid_fd = None
    pid_info = None
    try:
        directory_info = os.fstat(directory_fd)
        control_gid = grp.getgrnam("lm-vm-control").gr_gid
        directory_identity = (directory_info.st_uid, directory_info.st_gid,
                              stat.S_IMODE(directory_info.st_mode))
        if (not stat.S_ISDIR(directory_info.st_mode)
                or directory_identity not in {
                    (0, control_gid, 0o750),
                    (owner.pw_uid, instance.vm_gid, 0o2710),
                }):
            raise Refused("profile workspace runtime directory has unsafe metadata")

        try:
            pid_path_info = os.stat(pid_name, dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError:
            pid_path_info = None
        if pid_path_info is not None:
            try:
                pid_fd = os.open(
                    pid_name,
                    os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
                    dir_fd=directory_fd)
                pid_info = os.fstat(pid_fd)
            except OSError as error:
                raise Refused("preserving unexpected profile workspace pid-file evidence") from error
            if (not stat.S_ISREG(pid_info.st_mode) or pid_info.st_uid != owner.pw_uid
                    or pid_info.st_gid != instance.vm_gid
                    or stat.S_IMODE(pid_info.st_mode) != 0o600
                    or pid_info.st_nlink != 1 or not 0 < pid_info.st_size <= 64
                    or (pid_path_info.st_dev, pid_path_info.st_ino)
                    != (pid_info.st_dev, pid_info.st_ino)):
                raise Refused("preserving unexpected profile workspace pid-file evidence")
            try:
                fcntl.flock(pid_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise Refused("preserving live profile workspace pid-file evidence") from error
            except OSError as error:
                raise Refused("profile workspace pid-file staleness could not be proven") from error
            pid_payload = os.read(pid_fd, 65)
            if (not re.fullmatch(rb"[1-9][0-9]{0,8}\n", pid_payload)
                    or len(pid_payload) != pid_info.st_size):
                raise Refused("preserving malformed profile workspace pid-file evidence")

        try:
            info = os.stat(path.name, dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError:
            info = None
        if info is not None:
            if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != owner.pw_uid
                    or info.st_gid != instance.vm_gid
                    or stat.S_IMODE(info.st_mode) not in (0o660, 0o770, 0o700)
                    or info.st_nlink != 1):
                raise Refused("preserving unexpected profile workspace socket evidence")
            if stat.S_IMODE(info.st_mode) == 0o700:
                # This is virtiofsd's known pre-normalization mode when its
                # group option is intentionally omitted. Unlike a final 0660
                # socket, accept it only with the daemon's unlocked PID record
                # and proof that no unit start/stop job can still own it.
                if pid_info is None:
                    raise Refused(
                        "preserving pre-normalization profile workspace socket without pid provenance")
                state = _systemd_state(
                    instance.workspace_unit,
                    **({"deadline": deadline} if deadline is not None else {}))
                if state not in ("inactive", "failed"):
                    raise Refused(
                        "preserving pre-normalization profile workspace socket while its unit is not stopped")
                if _unit_has_pending_job(
                        instance.workspace_unit,
                        **({"deadline": deadline} if deadline is not None else {})):
                    raise Refused(
                        "preserving pre-normalization profile workspace socket while its unit is not stopped")
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                remaining = _stop_deadline_remaining(
                    deadline, action="profile workspace socket probe")
                probe.settimeout(1.0 if remaining is None else min(1.0, remaining))
                probe.connect(str(path))
            except OSError as error:
                if error.errno not in (errno.ECONNREFUSED, errno.ENOENT):
                    raise Refused("profile workspace socket is not provably stale") from error
            else:
                raise Refused("preserving live profile workspace socket evidence")
            finally:
                probe.close()
            try:
                current = os.stat(path.name, dir_fd=directory_fd, follow_symlinks=False)
            except FileNotFoundError:
                current = None
            if current is not None:
                if ((current.st_dev, current.st_ino) != (info.st_dev, info.st_ino)
                        or not stat.S_ISSOCK(current.st_mode)
                        or current.st_uid != owner.pw_uid or current.st_gid != instance.vm_gid
                        or stat.S_IMODE(current.st_mode) != stat.S_IMODE(info.st_mode)
                        or current.st_nlink != 1):
                    raise Refused("profile workspace socket changed during stale cleanup")
                if pid_info is not None:
                    if pid_fd is None:
                        raise Refused(
                            "profile workspace pid-file descriptor disappeared during stale cleanup")
                    try:
                        current_pid = os.stat(
                            pid_name, dir_fd=directory_fd, follow_symlinks=False)
                    except FileNotFoundError:
                        current_pid = None
                    if (current_pid is None
                            or (current_pid.st_dev, current_pid.st_ino)
                            != (pid_info.st_dev, pid_info.st_ino)
                            or not stat.S_ISREG(current_pid.st_mode)
                            or current_pid.st_uid != owner.pw_uid
                            or current_pid.st_gid != instance.vm_gid
                            or stat.S_IMODE(current_pid.st_mode) != 0o600
                            or current_pid.st_nlink != 1
                            or os.pread(pid_fd, 65, 0) != pid_payload):
                        raise Refused(
                            "profile workspace pid file changed before stale socket cleanup")
                _stop_deadline_remaining(
                    deadline, action="profile workspace socket retirement")
                os.unlink(path.name, dir_fd=directory_fd)

        if pid_fd is not None and pid_info is not None:
            try:
                current = os.stat(pid_name, dir_fd=directory_fd, follow_symlinks=False)
            except FileNotFoundError:
                current = None
            if current is not None:
                if ((current.st_dev, current.st_ino) != (pid_info.st_dev, pid_info.st_ino)
                        or not stat.S_ISREG(current.st_mode)
                        or current.st_uid != owner.pw_uid or current.st_gid != instance.vm_gid
                        or stat.S_IMODE(current.st_mode) != 0o600 or current.st_nlink != 1):
                    raise Refused("profile workspace pid file changed during stale cleanup")
                if os.pread(pid_fd, 65, 0) != pid_payload:
                    raise Refused("profile workspace pid-file content changed during stale cleanup")
                _stop_deadline_remaining(
                    deadline, action="profile workspace pid-file retirement")
                os.unlink(pid_name, dir_fd=directory_fd)
    finally:
        if pid_fd is not None:
            os.close(pid_fd)
        os.close(directory_fd)


def _cleanup_qmp_socket(instance, *, deadline: float | None = None) -> None:
    """Remove only a proven stale profile QMP socket after every unit stopped."""
    _stop_deadline_remaining(deadline, action="profile QMP socket cleanup")
    vm_user = pwd.getpwnam(instance.vm_user)
    _safe_root_dir(instance.qmp_runtime, uid=vm_user.pw_uid,
                   gid=vm_user.pw_gid, mode=0o700)
    path = instance.qmp_socket
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    _validate_profile_qmp_socket_stat(
        info, service_uid=vm_user.pw_uid, service_gid=vm_user.pw_gid)
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        remaining = _stop_deadline_remaining(deadline, action="profile QMP socket probe")
        probe.settimeout(1.0 if remaining is None else min(1.0, remaining))
        probe.connect(str(path))
    except OSError as error:
        if error.errno == errno.ENOENT:
            return
        if error.errno != errno.ECONNREFUSED:
            raise Refused("profile QMP socket is not provably stale") from error
    else:
        raise Refused("preserving live profile QMP socket evidence")
    finally:
        probe.close()
    try:
        current = os.lstat(path)
    except FileNotFoundError:
        return
    _validate_profile_qmp_socket_stat(
        current, service_uid=vm_user.pw_uid, service_gid=vm_user.pw_gid)
    if ((current.st_dev, current.st_ino) != (info.st_dev, info.st_ino)
            or current.st_nlink != info.st_nlink):
        raise Refused("profile QMP socket changed during stale cleanup")
    _stop_deadline_remaining(deadline, action="profile QMP socket retirement")
    os.unlink(path)


def _cleanup_metrics_socket(instance, *, deadline: float | None = None) -> None:
    """Remove only a proven stale per-profile host-metrics Unix socket."""
    _stop_deadline_remaining(deadline, action="profile metrics socket cleanup")
    vm_user = pwd.getpwnam(instance.vm_user)
    _safe_root_dir(instance.qmp_runtime, uid=vm_user.pw_uid,
                   gid=vm_user.pw_gid, mode=0o700)
    path = instance.metrics_socket
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    if (not stat.S_ISSOCK(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != vm_user.pw_uid or info.st_gid != vm_user.pw_gid
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
        raise Refused("preserving unexpected profile metrics socket evidence")
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        remaining = _stop_deadline_remaining(
            deadline, action="profile metrics socket probe")
        probe.settimeout(1.0 if remaining is None else min(1.0, remaining))
        probe.connect(str(path))
    except OSError as error:
        if error.errno not in (errno.ECONNREFUSED, errno.ENOENT):
            raise Refused("profile metrics socket is not provably stale") from error
    else:
        raise Refused("preserving live profile metrics socket evidence")
    finally:
        probe.close()
    try:
        current = os.lstat(path)
    except FileNotFoundError:
        return
    if ((current.st_dev, current.st_ino) != (info.st_dev, info.st_ino)
            or not stat.S_ISSOCK(current.st_mode) or current.st_uid != vm_user.pw_uid
            or current.st_gid != vm_user.pw_gid
             or stat.S_IMODE(current.st_mode) != 0o600 or current.st_nlink != 1):
        raise Refused("profile metrics socket changed during stale cleanup")
    _stop_deadline_remaining(deadline, action="profile metrics socket retirement")
    os.unlink(path)


def _service_proxy(name: str) -> None:
    if os.geteuid() != 0:
        raise Refused("profile proxy service entrypoint must be invoked by its fixed systemd unit")
    maintenance_fd = _take_maintenance_lock(exclusive=False)
    code_lock_fd = None
    sha_lock_fd = None
    try:
        code_lock_fd = _take_code_lock()
        _core_mapping, mapping, instance = _load_profile(name, verify_runtime=False)
        sha_lock_fd = _take_sha_lock(mapping["runtime"]["sha"], exclusive=False, create=True)
        if _runtime_manifest(mapping["runtime"]["sha"]) != mapping["runtime"]["manifest_sha256"]:
            raise Refused("pinned profile runtime no longer matches its installed manifest")
        _verify_unit_bytes(instance.proxy_unit, _expected_unit_text(instance, role="proxy"))
        if CODE_MARKER.exists() or CODE_MARKER.is_symlink():
            raise Refused("profile proxy start is blocked by an incomplete fixed-code update")
        _ensure_runtime_dirs(instance)
        port_file = instance.proxy_port_file
        proxy_user = pwd.getpwnam(instance.proxy_user)
        proxy_path = _lib_path("proxy.py", instance)
        _check_protected_ancestry(proxy_path.parent)
        _require_regular(proxy_path, uid=0, gid=0, mode=0o644)
        # The proxy keeps both the shared maintenance and per-SHA leases after
        # dropping privileges; only the root-opened descriptors are inherited.
        os.set_inheritable(code_lock_fd, True)
        os.set_inheritable(sha_lock_fd, True)
        os.set_inheritable(maintenance_fd, True)
        _drop_privileges(proxy_user, [])
        if port_file.exists() or port_file.is_symlink():
            raise Refused("preserving pre-existing profile proxy port-file evidence")
        os.environ.clear()
        os.environ.update({"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/nonexistent",
                           "LANG": "C", "LC_ALL": "C"})
        os.execv("/usr/bin/python3", ["/usr/bin/python3", "-I", str(proxy_path),
                                       "--port-file", str(port_file),
                                       "--port", str(instance.proxy_port)])
    except BaseException:
        if code_lock_fd is not None:
            os.close(code_lock_fd)
        if sha_lock_fd is not None:
            os.close(sha_lock_fd)
        os.close(maintenance_fd)
        raise


def _service_proxy_ready(name: str) -> None:
    """Gate the profile proxy unit on its private marker and live listener."""
    if os.geteuid() != 0:
        raise Refused("profile proxy readiness entrypoint must be invoked by its fixed systemd unit")
    _core_mapping, mapping, instance = _load_profile(name, verify_runtime=False)
    _verify_unit_bytes(instance.proxy_unit, _expected_unit_text(instance, role="proxy"))
    if CODE_MARKER.exists() or CODE_MARKER.is_symlink():
        raise Refused("profile proxy readiness is blocked by an incomplete fixed-code update")
    proxy_user = pwd.getpwnam(instance.proxy_user)
    _safe_root_dir(instance.proxy_runtime, uid=proxy_user.pw_uid,
                   gid=proxy_user.pw_gid, mode=0o700)
    with _system_vm_lease(instance, mapping) as lifecycle:
        _drop_privileges(proxy_user, [])
        _wait_proxy_ready(instance, lifecycle)


def _systemd_state(unit: str, *, deadline: float | None = None) -> str:
    remaining = _stop_deadline_remaining(
        deadline, action=f"profile systemd state proof ({unit})")
    result = subprocess.run(["/usr/bin/systemctl", "show", "--property=ActiveState", "--value", unit],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True,
                            timeout=10 if remaining is None else min(10, remaining),
                            check=False)
    _stop_deadline_remaining(deadline, action=f"profile systemd state proof ({unit})")
    if result.returncode:
        raise Refused("could not verify named profile systemd state")
    state = result.stdout.strip()
    if state not in ("inactive", "failed", "active", "activating", "deactivating", "reloading"):
        raise Refused("named profile systemd state is ambiguous")
    return state


def _profile_start_unit_state(unit: str) -> str:
    """Read a bounded, allowlisted systemd state for startup progress only."""
    try:
        result = subprocess.run(
            ["/usr/bin/systemctl", "show", "--property=ActiveState", "--value", unit],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True, timeout=2, check=False)
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return "unknown"
    state = result.stdout.strip() if isinstance(result.stdout, str) else "unknown"
    if result.returncode or state not in (
            "inactive", "failed", "active", "activating", "deactivating", "reloading"):
        return "unknown"
    return state


PROFILE_UNIT_ROLES = ("vm", "proxy", "workspace", "metrics")
SINGLETON_UNITS = (
    "little-mester-vm.service", "little-mester-vm-proxy.service",
    "little-mester-vm-workspace.service", "little-mester-vm-metrics.service",
)
SINGLETON_GUARDS = {
    "little-mester-vm.service": pathlib.Path(
        "/etc/systemd/system/little-mester-vm.service.d/95-profile-exclusion.conf"),
    "little-mester-vm-proxy.service": pathlib.Path(
        "/etc/systemd/system/little-mester-vm-proxy.service.d/95-profile-exclusion.conf"),
    "little-mester-vm-workspace.service": pathlib.Path(
        "/etc/systemd/system/little-mester-vm-workspace.service.d/95-profile-exclusion.conf"),
    "little-mester-vm-metrics.service": pathlib.Path(
        "/etc/systemd/system/little-mester-vm-metrics.service.d/95-profile-exclusion.conf"),
}


def _rename_noreplace(source_fd: int, source_name: str,
                       target_fd: int, target_name: str) -> None:
    """Atomically move one journal-owned leaf without replacing existing evidence."""
    try:
        renameat2 = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError as error:
        raise Refused("safe no-replace rename is unavailable on this host") from error
    renameat2.argtypes = (ctypes.c_int, ctypes.c_char_p,
                          ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    renameat2.restype = ctypes.c_int
    result = renameat2(source_fd, os.fsencode(source_name),
                       target_fd, os.fsencode(target_name), 1)
    if result != 0:
        error_number = ctypes.get_errno()
        raise Refused(f"profile reset could not safely move an artifact (errno={error_number})")


def _profile_unit_names(instance) -> tuple[str, ...]:
    return tuple(getattr(instance, f"{role}_unit") for role in PROFILE_UNIT_ROLES)


@dataclasses.dataclass(frozen=True)
class _ProfileStopResult:
    returncode: int
    deadline: float | None


def _profile_unit_graph_is_absent(
        states: dict[str, dict[str, str]], units: tuple[str, ...]) -> bool:
    return (set(states) == set(units)
            and all(state.get("LoadState") == "not-found"
                    and state.get("ActiveState") == "inactive"
                    and state.get("MainPID") == "0"
                    and state.get("ControlGroup") == ""
                    for state in states.values()))


def _confirm_absent_profile_unit_graph(instance, *, deadline: float) -> None:
    """Prove stable complete absence without ever issuing a stop command."""
    units = _profile_unit_names(instance)
    _stop_deadline_remaining(deadline, action="profile shutdown absence proof")
    initial = {
        unit: _query_systemd_unit(unit, deadline=deadline) for unit in units
    }
    if not _profile_unit_graph_is_absent(initial, units):
        raise Refused("profile unit graph was not completely absent before shutdown")
    _check_profile_jobs(units, deadline=deadline)
    for unit in units:
        _require_empty_cgroup_tree(
            f"/system.slice/{unit}", unit=unit, deadline=deadline)
    repeated = {
        unit: _query_systemd_unit(unit, deadline=deadline) for unit in units
    }
    if not _profile_unit_graph_is_absent(repeated, units):
        raise Refused("profile unit appeared during confirmed-absence shutdown")
    _check_profile_jobs(units, deadline=deadline)
    for unit in units:
        _require_empty_cgroup_tree(
            f"/system.slice/{unit}", unit=unit, deadline=deadline)
    _stop_deadline_remaining(deadline, action="profile shutdown absence proof")


def _stop_profile_systemd_units(
        instance, *, timeout: float = 60.0, deadline: float | None = None,
        mapping: dict | None = None, expected_profile_identity: object | None = None,
        catalog_fd: int | None = None) -> _ProfileStopResult:
    """Stop the derived profile unit graph inside one absolute bounded transaction."""
    if type(timeout) not in (int, float) or not 0 < timeout <= 120:
        raise Refused("profile systemd shutdown bounds are invalid")
    if deadline is None:
        deadline = time.monotonic() + timeout
    _stop_deadline_remaining(deadline, action="profile shutdown preflight")
    policy = _core()._instance_policy()
    try:
        units = policy.systemd_unit_names(instance)
    except policy.InvalidInstance as error:
        raise Refused(f"profile systemd shutdown graph was refused: {error}") from error
    if getattr(instance, "kind", None) != "profile":
        raise Refused("profile systemd shutdown requires a named profile instance")

    verify_loaded_before_stop = None
    if expected_profile_identity is not None:
        if mapping is None:
            raise Refused("receipt-bound profile shutdown has no validated mapping")
        _require_profile_cleanup_identity(
            mapping, instance, expected_profile_identity,
            deadline=deadline, catalog_fd=catalog_fd)
        effective_graph = _require_profile_cleanup_effective_units(
            instance, mapping, expected_profile_identity, deadline=deadline)
        if effective_graph == "absent":
            _confirm_absent_profile_unit_graph(instance, deadline=deadline)
            return _ProfileStopResult(0, deadline)

        def verify_loaded_before_stop() -> None:
            if _require_profile_cleanup_effective_units(
                    instance, mapping, expected_profile_identity,
                    deadline=deadline) != "loaded":
                raise Refused(
                    "receipt-bound profile unit graph changed before systemd stop")

    try:
        remaining = _stop_deadline_remaining(deadline, action="profile systemd shutdown")
        stop_result = policy.stop_active_instance_services(
            instance, timeout=min(120.0, remaining), deadline=deadline,
            before_stop=verify_loaded_before_stop)
    except policy.SystemdGraphAbsent:
        # An external unload racing the effective-unit proof is a no-stop path.
        _confirm_absent_profile_unit_graph(instance, deadline=deadline)
        return _ProfileStopResult(0, deadline)
    except policy.InvalidInstance as error:
        raise Refused(f"profile systemd shutdown was refused: {error}") from error

    if _profile_unit_graph_is_absent(stop_result.states, units):
        _confirm_absent_profile_unit_graph(instance, deadline=deadline)
        return _ProfileStopResult(stop_result.returncode, deadline)
    if (set(stop_result.states) != set(units)
            or {state.get("LoadState") for state in stop_result.states.values()} != {"loaded"}):
        raise Refused("profile shutdown left a mixed or ambiguous systemd unit graph")

    for unit in units:
        _stop_deadline_remaining(deadline, action="profile shutdown cgroup verification")
        state = stop_result.states[unit]
        if (state["LoadState"] != "loaded"
                or state["ActiveState"] not in ("inactive", "failed")
                or state["MainPID"] != "0"):
            raise Refused(f"systemd stop transaction did not stop all profile services: {unit}")
        expected_cgroup = f"/system.slice/{unit}"
        cgroup = state["ControlGroup"] or expected_cgroup
        if cgroup != expected_cgroup:
            raise Refused(f"profile service cgroup changed during shutdown ({unit})")
        _require_empty_cgroup_tree(cgroup, unit=unit, deadline=deadline)
        _stop_deadline_remaining(deadline, action="profile shutdown cgroup verification")
    return _ProfileStopResult(stop_result.returncode, deadline)


def _require_profile_units_stopped(instance, *,
                                   deadline: float | None = None) -> None:
    units = _profile_unit_names(instance)
    for unit in units:
        _stop_deadline_remaining(deadline, action="profile stopped-unit verification")
        try:
            _systemd_removal_state(
                unit, missing_authorized=False, deadline=deadline)
        except Refused as error:
            raise Refused(f"profile reset requires known inactive, unmasked units ({unit})") from error
    _check_profile_jobs(units, deadline=deadline)
    _assert_profile_ports_unbound(instance, deadline=deadline)
    _stop_deadline_remaining(deadline, action="profile stopped-unit verification")


def _require_profile_shutdown_terminal(instance, *,
                                       deadline: float | None = None,
                                       expected_ports: tuple[int, int, int] | None = None) -> str:
    """Prove the accepted stopped or absent graph after profile shutdown cleanup."""
    units = _profile_unit_names(instance)
    states = {}
    for unit in units:
        _stop_deadline_remaining(deadline, action="profile shutdown terminal proof")
        states[unit] = _query_systemd_unit(unit, deadline=deadline)
    load_states = {values["LoadState"] for values in states.values()}
    if load_states not in ({"not-found"}, {"loaded"}):
        raise Refused("profile shutdown terminal graph is mixed or ambiguous")
    graph_state = "absent" if load_states == {"not-found"} else "loaded"
    for unit, values in states.items():
        if values["LoadState"] == "not-found":
            if (values["ActiveState"] != "inactive" or values["MainPID"] != "0"
                    or values["ControlGroup"]):
                raise Refused(f"absent profile unit has live or ambiguous state ({unit})")
            cgroup = f"/system.slice/{unit}"
        elif values["LoadState"] == "loaded":
            if (values["ActiveState"] not in ("inactive", "failed")
                    or values["MainPID"] != "0"):
                raise Refused(f"profile unit is not terminally stopped ({unit})")
            cgroup = values["ControlGroup"] or f"/system.slice/{unit}"
            if cgroup != f"/system.slice/{unit}":
                raise Refused(f"profile unit cgroup changed during terminal proof ({unit})")
        else:
            raise Refused(f"profile unit is loaded, masked, or ambiguous ({unit})")
        _require_empty_cgroup_tree(cgroup, unit=unit, deadline=deadline)
    _check_profile_jobs(units, deadline=deadline)
    if expected_ports is None:
        _assert_profile_ports_unbound(instance, deadline=deadline)
    else:
        if (type(expected_ports) is not tuple or len(expected_ports) != 3
                or any(type(port) is not int or not 1 <= port <= 65535
                       for port in expected_ports)
                or len(set(expected_ports)) != 3):
            raise Refused("profile shutdown terminal port identity is malformed")
        _assert_profile_ports_unbound(
            instance, deadline=deadline, expected_ports=expected_ports)
    _stop_deadline_remaining(deadline, action="profile shutdown terminal proof")
    return graph_state


PROFILE_RESET_ARTIFACT_MODES = {
    "disk": 0o600,
    "seed": 0o600,
    "host-private": 0o600,
    "host-public": 0o644,
    "client-private": 0o600,
    "client-public": 0o644,
    "known-hosts": 0o600,
}
PROFILE_RESET_DIGEST_ARTIFACTS = frozenset(
    ("seed", "host-public", "client-public", "known-hosts"))


def _validate_reset_artifact_spec(spec: dict) -> None:
    if type(spec) is not dict:
        raise Refused("profile reset artifact specification is malformed")
    key = spec.get("key")
    if not isinstance(key, str) or key not in PROFILE_RESET_ARTIFACT_MODES:
        raise Refused("profile reset artifact specification has an unknown key")
    if (type(spec.get("disk")) is not bool or spec["disk"] != (key == "disk")
            or not isinstance(spec.get("path"), pathlib.Path)
            or type(spec.get("uid")) is not int or spec["uid"] < 0
            or type(spec.get("gid")) is not int or spec["gid"] < 0
            or type(spec.get("mode")) is not int
            or spec["mode"] != PROFILE_RESET_ARTIFACT_MODES[key]):
        raise Refused(f"profile reset artifact specification is invalid: {key}")
    record = spec.get("record")
    if type(record) is not dict:
        raise Refused(f"profile reset artifact record is malformed: {key}")
    if key == "disk":
        expected_shapes = (
            {"virtual_size", "allocated_bytes"},
            {"device", "inode", "virtual_size", "allocated_bytes"},
        )
        if ("base_path" not in spec
                or not isinstance(spec["base_path"], (str, pathlib.Path))
                or not pathlib.Path(spec["base_path"]).is_absolute()):
            raise Refused("profile reset disk base specification is malformed")
    elif key in PROFILE_RESET_DIGEST_ARTIFACTS:
        expected_shapes = ({"sha256"}, {"device", "inode", "sha256"})
    else:
        expected_shapes = (set(), {"device", "inode"})
    if set(record) not in expected_shapes:
        raise Refused(f"profile reset artifact record has an invalid shape: {key}")
    if "device" in record and (
            type(record["device"]) is not int or record["device"] < 0
            or type(record["inode"]) is not int or record["inode"] <= 0):
        raise Refused(f"profile reset legacy artifact identity is malformed: {key}")
    if key == "disk":
        overlay_size = _core().PROFILE_OVERLAY_SIZE
        if (type(record.get("virtual_size")) is not int
                or record["virtual_size"] != overlay_size
                or type(record.get("allocated_bytes")) is not int
                or not 1 <= record["allocated_bytes"] < overlay_size):
            raise Refused("profile reset disk geometry record is malformed")
    elif key in PROFILE_RESET_DIGEST_ARTIFACTS:
        if (not isinstance(record.get("sha256"), str)
                or re.fullmatch(r"[0-9a-f]{64}", record["sha256"]) is None):
            raise Refused(f"profile reset artifact digest is malformed: {key}")
    if ("read_only" in spec and type(spec["read_only"]) is not bool):
        raise Refused(f"profile reset artifact access mode is malformed: {key}")
    if ("require_record_identity" in spec
            and (type(spec["require_record_identity"]) is not bool
                 or (spec["require_record_identity"] and key != "disk"))):
        raise Refused(f"profile reset artifact identity requirement is malformed: {key}")


def _validate_reset_artifact_specs(specs: list[dict]) -> list[dict]:
    if type(specs) is not list or len(specs) != len(PROFILE_RESET_ARTIFACT_MODES):
        raise Refused("profile reset artifact inventory is incomplete")
    keys = []
    for spec in specs:
        _validate_reset_artifact_spec(spec)
        keys.append(spec["key"])
    if len(set(keys)) != len(keys) or set(keys) != set(PROFILE_RESET_ARTIFACT_MODES):
        raise Refused("profile reset artifact inventory is duplicated or incomplete")
    return specs


def _reset_artifact_specs(mapping: dict, instance) -> list[dict]:
    artifacts = mapping["provisioning"]["artifacts"]
    owner = pwd.getpwuid(mapping["owner_uid"])
    vm_uid, vm_gid = instance.vm_uid, instance.vm_gid
    specs = [
        {"key": "disk", "path": instance.disk, "uid": vm_uid, "gid": vm_gid,
         "mode": 0o600, "record": artifacts["disk"], "disk": True,
         "base_path": str(instance.base_path)},
        {"key": "seed", "path": instance.seed, "uid": vm_uid, "gid": vm_gid,
         "mode": 0o600, "record": artifacts["seed"], "disk": False},
        {"key": "host-private", "path": instance.host_key, "uid": vm_uid, "gid": vm_gid,
         "mode": 0o600, "record": artifacts["host_private"], "disk": False},
        {"key": "host-public", "path": pathlib.Path(str(instance.host_key) + ".pub"),
         "uid": vm_uid, "gid": vm_gid, "mode": 0o644, "record": artifacts["host_public"],
         "disk": False},
        {"key": "client-private", "path": instance.control_key,
         "uid": mapping["owner_uid"], "gid": owner.pw_gid, "mode": 0o600,
         "record": artifacts["client_private"], "disk": False},
        {"key": "client-public", "path": pathlib.Path(str(instance.control_key) + ".pub"),
         "uid": mapping["owner_uid"], "gid": owner.pw_gid, "mode": 0o644,
         "record": artifacts["client_public"], "disk": False},
        {"key": "known-hosts", "path": instance.known_hosts,
         "uid": mapping["owner_uid"], "gid": owner.pw_gid, "mode": 0o600,
         "record": artifacts["known_hosts"], "disk": False},
    ]
    return _validate_reset_artifact_specs(specs)


def _verify_reset_artifact(path: pathlib.Path, spec: dict, core) -> os.stat_result:
    _validate_reset_artifact_spec(spec)
    flags = os.O_RDWR if spec["disk"] and not spec.get("read_only", False) else os.O_RDONLY
    try:
        fd = os.open(path, flags | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise Refused(f"profile reset artifact is unavailable: {spec['key']}") from error
    try:
        info = os.fstat(fd)
        record = spec["record"]
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != spec["uid"]
                or info.st_gid != spec["gid"] or stat.S_IMODE(info.st_mode) != spec["mode"]
                or info.st_nlink != 1):
            raise Refused(f"profile reset artifact metadata is unsafe: {spec['key']}")
        if spec["disk"]:
            if (spec.get("require_record_identity")
                    and ("device" not in record
                         or (info.st_dev, info.st_ino)
                         != (record["device"], record["inode"]))):
                raise Refused("profile reset disk identity differs from its protected mapping")
            try:
                observed = core.inspect_profile_overlay_fd(
                    fd, expected_base=str(spec["base_path"]),
                    expected_uid=spec["uid"])
            except core.Refused as error:
                raise Refused("profile reset disk overlay is malformed or unsafe") from error
            # Guest writes/discard change allocation. Preserve capacity and
            # sparse bounds without a reboot-volatile persistent inode pin.
            if (observed["virtual_size"] != record["virtual_size"]
                    or not 0 < observed["allocated_bytes"] < record["virtual_size"]):
                raise Refused("profile reset disk geometry/allocation differs from its protected mapping")
        elif "sha256" in record and _sha256_fd(fd) != record["sha256"]:
            raise Refused(f"profile reset artifact digest changed: {spec['key']}")
        try:
            current = os.stat(path, follow_symlinks=False)
        except OSError as error:
            raise Refused(f"profile reset artifact changed while being checked: {spec['key']}") from error
        if (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino):
            raise Refused(f"profile reset artifact path changed: {spec['key']}")
        return info
    finally:
        os.close(fd)


def _profile_verification_unit(unit: str, *, expected_dropins: set[str]) -> dict[str, str]:
    """Verify a generated profile unit is loaded from only its protected inputs."""
    properties = ("LoadState", "ActiveState", "MainPID", "Result", "FragmentPath",
                  "DropInPaths", "NeedDaemonReload", "ControlGroup")
    result = subprocess.run(
        ["/usr/bin/systemctl", "show", "--no-pager",
         *[f"--property={name}" for name in properties], unit],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True, timeout=10, check=False)
    if result.returncode:
        raise Refused(f"could not verify the loaded profile unit ({unit})")
    observed: dict[str, str] = {}
    for line in result.stdout.splitlines():
        key, separator, value = line.partition("=")
        if not separator or key in observed:
            raise Refused(f"loaded profile unit evidence is malformed ({unit})")
        observed[key] = value
    if set(observed) != set(properties):
        raise Refused(f"loaded profile unit evidence is incomplete ({unit})")
    dropins = set(observed["DropInPaths"].split())
    expected_fragment = str(PROFILE_UNIT_DIRECTORY / unit)
    if (observed["LoadState"] != "loaded"
            or observed["FragmentPath"] != expected_fragment
            or dropins != expected_dropins
            or observed["NeedDaemonReload"] != "no"):
        raise Refused(f"loaded profile unit differs from its protected configuration ({unit})")
    state = observed["ActiveState"]
    try:
        main_pid = int(observed["MainPID"])
    except ValueError as error:
        raise Refused(f"loaded profile unit has an invalid MainPID ({unit})") from error
    if state == "active":
        if main_pid <= 1 or observed["Result"] != "success":
            raise Refused(f"active profile unit has not passed readiness ({unit})")
    elif state == "inactive":
        if main_pid != 0:
            raise Refused(f"inactive profile unit has an unexpected MainPID ({unit})")
        if observed["ControlGroup"]:
            _require_empty_cgroup_tree(observed["ControlGroup"], unit=unit)
    else:
        raise Refused(f"profile unit is failed or transitioning ({unit}: {state})")
    return observed


def _verify_profile_readonly(name: str, caller_uid: int) -> dict[str, Any]:
    """Verify one selected installed profile without starting or repairing it."""
    core, mapping, instance = _load_profile(
        name, owner_uid=caller_uid, verify_runtime=True, require_ready=True,
        create_runtime_lock=False)
    sha_fd = _take_sha_lock(mapping["runtime"]["sha"], exclusive=False, create=False)
    try:
        runtime_manifest = _runtime_manifest(mapping["runtime"]["sha"])
        if runtime_manifest != mapping["runtime"]["manifest_sha256"]:
            raise Refused("pinned profile runtime no longer matches its recorded manifest")
        if _host_assigned_workspace(mapping):
            _verify_profile_virtiofs_root()
        _verify_profile_accounts(mapping)
        _verify_owner_ssh_artifacts(mapping, instance)
        for role in PROFILE_UNIT_ROLES:
            unit = getattr(instance, f"{role}_unit")
            _verify_unit_bytes(unit, _expected_unit_text(instance, role=role))
        expected_dropin = (
            _expected_workspace_dropin(instance)
            if _host_assigned_workspace(mapping) else None)
        _verify_profile_workspace_configuration(instance, mapping)
        workspace_live = None
        if _host_assigned_workspace(mapping):
            _require_recorded_workspace_account(mapping)
            workspace_live = _verify_profile_workspace_record(instance, mapping["workspace"])
            _check_profile_workspace_overlap(core, instance, mapping["workspace"])

        disk_identity = None
        for spec in _reset_artifact_specs(mapping, instance):
            spec["read_only"] = True
            info = _verify_reset_artifact(spec["path"], spec, core)
            if spec["disk"]:
                disk_identity = {"device": info.st_dev, "inode": info.st_ino}
        if disk_identity is None:
            raise Refused("ready profile mapping has no verified persistent disk")

        expected_workspace_dropins = (
            {str(instance.workspace_dropin)} if expected_dropin is not None else set())
        unit_states = {}
        for role in PROFILE_UNIT_ROLES:
            unit = getattr(instance, f"{role}_unit")
            unit_states[role] = _profile_verification_unit(
                unit,
                expected_dropins=(expected_workspace_dropins if role == "workspace" else set()))
        _check_unit_jobs(_profile_unit_names(instance), action="profile verification")
        workspace_public = None
        if _guest_local_workspace(mapping):
            workspace_public = {"kind": "guest-local"}
        elif _host_assigned_workspace(mapping):
            if workspace_live is None:
                raise Refused("profile workspace live identity was not captured")
            workspace_public = {
                "path": mapping["workspace"]["path"],
                "device": workspace_live["device"],
                "inode": workspace_live["inode"],
                "mount_id": workspace_live["mount_id"],
                "owner_uid": mapping["owner_uid"],
                "owner_gid": pwd.getpwuid(mapping["owner_uid"]).pw_gid,
            }
        return {
            "schema_version": 1,
            "name": name,
            "owner_uid": caller_uid,
            "runtime": {"sha": mapping["runtime"]["sha"],
                        "manifest_sha256": runtime_manifest},
            "units": {role: getattr(instance, f"{role}_unit")
                      for role in PROFILE_UNIT_ROLES},
            "services": unit_states,
            "ports": {"ssh": instance.ssh_port, "proxy": instance.proxy_port,
                      "metrics": instance.metrics_port},
            "metrics_socket": str(instance.metrics_socket),
            "metrics_user": instance.vm_user,
            "disk": disk_identity,
            "workspace": workspace_public,
        }
    finally:
        os.close(sha_fd)


def _profile_mapping_update(core, mapping: dict) -> dict:
    path = MAPPING_ROOT / mapping["name"] / "profile.json"
    try:
        info = os.lstat(path)
    except OSError as error:
        raise Refused("profile mapping disappeared during a lifecycle transaction") from error
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1):
        raise Refused("profile mapping identity is unsafe during a lifecycle transaction")
    core.atomic_write_mapping(path, mapping, expected_existing=(info.st_dev, info.st_ino))
    return mapping


def _reset_profile_mapping_update(core, mapping: dict) -> dict:
    # Kept as a narrow compatibility name for reset/reprovision callers/tests.
    return _profile_mapping_update(core, mapping)


def _reset_phase(mapping: dict, phase: str) -> dict:
    updated = json.loads(json.dumps(mapping))
    updated["transaction"]["phase"] = phase
    return updated


def _confirm_profile_reset(name: str) -> None:
    try:
        tty_fd = os.open("/dev/tty", os.O_RDWR | os.O_CLOEXEC | os.O_NOCTTY)
    except OSError as error:
        raise Refused("profile reset requires an interactive controlling terminal") from error
    try:
        if not os.isatty(tty_fd):
            raise Refused("profile reset requires an interactive controlling terminal")
        prompt = ("This resets the named profile's disk, seed, and SSH identities; "
                  "workspace, runtime, base, allocation, and service identity are retained.\n"
                  f"Type reset {name} to confirm: ").encode("ascii")
        os.write(tty_fd, prompt)
        answer = bytearray()
        while len(answer) <= 64:
            chunk = os.read(tty_fd, 1)
            if not chunk or chunk == b"\n":
                break
            answer.extend(chunk)
        if bytes(answer) != f"reset {name}".encode("ascii"):
            raise Refused("profile reset was not confirmed")
    finally:
        os.close(tty_fd)


def _confirm_profile_remove(name: str) -> None:
    try:
        tty_fd = os.open("/dev/tty", os.O_RDWR | os.O_CLOEXEC | os.O_NOCTTY)
    except OSError as error:
        raise Refused("profile removal requires an interactive controlling terminal") from error
    try:
        if not os.isatty(tty_fd):
            raise Refused("profile removal requires an interactive controlling terminal")
        prompt = ("This permanently removes this profile's units, private state, and service accounts; "
                  "workspace, installed runtimes, and the shared base are retained.\n"
                  f"Type remove {name} to confirm: ").encode("ascii")
        os.write(tty_fd, prompt)
        answer = bytearray()
        while len(answer) <= 64:
            chunk = os.read(tty_fd, 1)
            if not chunk or chunk == b"\n":
                break
            answer.extend(chunk)
        if bytes(answer) != f"remove {name}".encode("ascii"):
            raise Refused("profile removal was not confirmed")
    finally:
        os.close(tty_fd)


def _reset_profile(name: str, caller_uid: int) -> None:
    core = _core()
    try:
        mapping, instance = core.load_mapping(
            name, expected_owner_uid=caller_uid, require_ready=False)
    except (core.Refused, OSError) as error:
        raise Refused("profile metadata is unavailable or invalid") from error
    if mapping["state"] == "unprovisioned":
        print(f"Named profile {name} is already unprovisioned; persistent configuration was retained.")
        return
    if mapping["state"] not in ("ready", "resetting"):
        raise Refused("profile reset cannot start during another lifecycle transaction")
    if mapping["state"] == "resetting" and mapping["transaction"]["operation"] != "reset":
        raise Refused("profile reset found a foreign lifecycle transaction")
    _reset_profile_verified(core, mapping, instance)


def _reset_profile_verified(core, mapping: dict, instance) -> None:
    _require_profile_units_stopped(instance)
    _verify_profile_accounts(mapping)
    for role in PROFILE_UNIT_ROLES:
        unit = getattr(instance, f"{role}_unit")
        _verify_unit_bytes(unit, _expected_unit_text(instance, role=role))
    _verify_profile_workspace_configuration(instance, mapping)
    _verify_reset_layout(mapping, instance)
    _confirm_profile_reset(mapping["name"])
    specs = _reset_artifact_specs(mapping, instance)
    if mapping["state"] == "ready":
        for spec in specs:
            _verify_reset_artifact(
                spec["path"], {**spec, "base_path": instance.base_path}, core)
        updated = json.loads(json.dumps(mapping))
        transaction_id = str(uuid.uuid4())
        updated["state"] = "resetting"
        updated["transaction"] = {
            "schema_version": 2, "operation": "reset", "transaction_id": transaction_id,
            "phase": "prepared", "generation": mapping["provisioning"]["generation"],
        }
        mapping = _reset_profile_mapping_update(core, updated)
    transaction_id = mapping["transaction"]["transaction_id"]
    stage = instance.state_root / f".reset-{transaction_id}"
    if not stage.exists() and not stage.is_symlink():
        _mkdir(stage, mode=0o700)
        _fsync_directory(instance.state_root)
    else:
        _safe_root_dir(stage, mode=0o700)
    _resume_profile_reset(core, mapping, instance, specs, stage)


def _fsync_directory(path: pathlib.Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _verify_profile_accounts(mapping: dict, *, allow_blank_marker: bool = False) -> None:
    for role in _profile_account_roles(mapping):
        record = mapping["accounts"][role]
        expected_home = (str(STATE_ROOT / mapping["name"] / "vm")
                         if role == "vm" else "/var/empty")
        _verify_profile_account_identity(
            record["name"], record["uid"], record["gid"], expected_home,
            _profile_account_marker(mapping["owner_uid"], mapping["name"], role),
            allow_blank_marker=allow_blank_marker)


def _profile_account_roles(mapping: dict) -> tuple[str, ...]:
    """Keep pre-workspace-account v2 profiles readable/removable without migration."""
    accounts = mapping.get("accounts")
    if not isinstance(accounts, dict) or set(accounts) not in (
            {"vm", "proxy"}, {"vm", "proxy", "workspace"}):
        raise Refused("profile account inventory is malformed")
    return tuple(role for role in ("vm", "proxy", "workspace") if role in accounts)


def _require_recorded_workspace_account(mapping: dict) -> None:
    if "workspace" not in _profile_account_roles(mapping):
        raise Refused(
            "legacy profile has no recorded workspace service identity; "
            "workspace start/reassignment is disabled without migrating its mapping")


def _verify_reset_layout(mapping: dict, instance) -> None:
    vm_user = pwd.getpwuid(instance.vm_uid)
    owner = pwd.getpwuid(mapping["owner_uid"])
    _safe_root_dir(instance.state_root, mode=0o711)
    _safe_root_dir(instance.vm_state, uid=vm_user.pw_uid, gid=instance.vm_gid, mode=0o700)
    _safe_root_dir(instance.client_state, uid=owner.pw_uid, gid=owner.pw_gid, mode=0o700)
    expected_vm = {instance.disk.name, instance.seed.name, instance.host_key.name,
                   pathlib.Path(str(instance.host_key) + ".pub").name}
    expected_client = {instance.control_key.name,
                       pathlib.Path(str(instance.control_key) + ".pub").name,
                       instance.known_hosts.name}
    try:
        actual_vm = set(os.listdir(instance.vm_state))
        actual_client = set(os.listdir(instance.client_state))
    except OSError as error:
        raise Refused("profile persistent artifact directories cannot be inspected") from error
    if mapping["state"] == "ready":
        valid = actual_vm == expected_vm and actual_client == expected_client
    else:
        valid = actual_vm <= expected_vm and actual_client <= expected_client
    if not valid:
        raise Refused("profile persistent state contains unknown reset artifacts")
    expected_root = {"vm", "client"}
    if mapping["state"] == "resetting":
        stage_name = f".reset-{mapping['transaction']['transaction_id']}"
        expected_with_stage = expected_root | {stage_name}
    else:
        expected_with_stage = expected_root
    try:
        root_entries = set(os.listdir(instance.state_root))
    except OSError as error:
        raise Refused("profile state root cannot be safely enumerated") from error
    if root_entries not in (expected_root, expected_with_stage):
        raise Refused("profile state root contains unknown persistent objects")


def _resume_profile_reset(core, mapping: dict, instance, specs: list[dict],
                          stage: pathlib.Path) -> None:
    keys = tuple(spec["key"] for spec in specs)
    phase = mapping["transaction"]["phase"]
    if phase not in ({"prepared", "retiring", "finished"}
                     | {f"{prefix}-{key}" for prefix in ("moving", "moved", "retire", "retired")
                        for key in keys}):
        raise Refused("profile reset journal phase is unsupported")
    try:
        stage_entries = set(os.listdir(stage))
    except FileNotFoundError:
        if phase != "finished":
            raise Refused("profile reset journal stage disappeared before completion")
        stage_entries = set()
    except OSError as error:
        raise Refused("profile reset journal stage cannot be inspected") from error
    if not stage_entries <= set(keys):
        raise Refused("profile reset journal stage contains unknown files")

    retiring = phase in ("retiring", "finished") or phase.startswith(("retire-", "retired-"))
    if not retiring:
        for spec in specs:
            source = spec["path"]
            staged = stage / spec["key"]
            source_exists = source.exists() or source.is_symlink()
            staged_exists = staged.exists() or staged.is_symlink()
            if source_exists and staged_exists:
                raise Refused("profile reset found duplicate source and staged artifacts")
            candidate = source if source_exists else staged
            if not source_exists and not staged_exists:
                raise Refused(f"profile reset lost an authorized artifact: {spec['key']}")
            _verify_reset_artifact(
                candidate, {**spec, "base_path": instance.base_path}, core)
            if source_exists:
                mapping = _reset_profile_mapping_update(
                    core, _reset_phase(mapping, f"moving-{spec['key']}"))
                source_fd = os.open(source.parent, os.O_RDONLY | os.O_DIRECTORY
                                    | os.O_NOFOLLOW | os.O_CLOEXEC)
                stage_fd = os.open(stage, os.O_RDONLY | os.O_DIRECTORY
                                   | os.O_NOFOLLOW | os.O_CLOEXEC)
                try:
                    _rename_noreplace(source_fd, source.name, stage_fd, spec["key"])
                    os.fsync(source_fd)
                    os.fsync(stage_fd)
                    # The source directories are owned by the profile users.
                    # Revalidate the object after the atomic move before any
                    # later retirement so a concurrent replacement is retained.
                    _verify_reset_artifact(
                        stage / spec["key"],
                        {**spec, "base_path": instance.base_path}, core)
                finally:
                    os.close(source_fd)
                    os.close(stage_fd)
            mapping = _reset_profile_mapping_update(
                core, _reset_phase(mapping, f"moved-{spec['key']}"))
        mapping = _reset_profile_mapping_update(core, _reset_phase(mapping, "retiring"))
        phase = "retiring"
    else:
        for spec in specs:
            source = spec["path"]
            if source.exists() or source.is_symlink():
                raise Refused("profile reset found a live artifact after retirement began")

    phase = mapping["transaction"]["phase"]
    if phase == "finished":
        completed = len(specs)
        current = None
    elif phase == "retiring":
        completed = 0
        current = None
    else:
        prefix, key = phase.split("-", 1)
        if prefix == "retire":
            completed, current = keys.index(key), key
        else:
            completed, current = keys.index(key) + 1, None
    for index, spec in enumerate(specs):
        staged = stage / spec["key"]
        exists = staged.exists() or staged.is_symlink()
        if index < completed:
            if exists:
                raise Refused("profile reset journal retained an already retired artifact")
            continue
        if index > completed and not exists:
            raise Refused("profile reset journal lost a not-yet-retired artifact")
        if index == completed and current is None and not exists:
            raise Refused("profile reset journal lost its next artifact")
        if exists:
            _verify_reset_artifact(
                staged, {**spec, "base_path": instance.base_path}, core)
            mapping = _reset_profile_mapping_update(
                core, _reset_phase(mapping, f"retire-{spec['key']}"))
            parent_fd = os.open(stage, os.O_RDONLY | os.O_DIRECTORY
                                | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                current_info = os.stat(spec["key"], dir_fd=parent_fd, follow_symlinks=False)
                expected_info = os.lstat(staged)
                if ((current_info.st_dev, current_info.st_ino)
                        != (expected_info.st_dev, expected_info.st_ino)):
                    raise Refused("profile reset artifact changed before retirement")
                os.unlink(spec["key"], dir_fd=parent_fd)
                os.fsync(parent_fd)
            finally:
                os.close(parent_fd)
        mapping = _reset_profile_mapping_update(
            core, _reset_phase(mapping, f"retired-{spec['key']}"))
    mapping = _reset_profile_mapping_update(core, _reset_phase(mapping, "finished"))
    try:
        os.rmdir(stage)
        _fsync_directory(instance.state_root)
    except FileNotFoundError:
        pass
    except OSError as error:
        raise Refused("profile reset could not retire its empty journal stage") from error
    updated = json.loads(json.dumps(mapping))
    updated["state"] = "unprovisioned"
    updated["transaction"] = None
    updated["provisioning"] = None
    _reset_profile_mapping_update(core, updated)
    print(f"Named profile {mapping['name']} is unprovisioned; workspace and runtime were retained.")


def _profile_provisioning_specs(mapping: dict, instance) -> list[dict]:
    if mapping["provisioning"] is None:
        raise Refused("profile reprovision journal has no artifact identity record")
    return _reset_artifact_specs(mapping, instance)


def _remove_phase(mapping: dict, phase: str) -> dict:
    updated = json.loads(json.dumps(mapping))
    updated["transaction"]["phase"] = phase
    return updated


def _remove_phase_order(mapping: dict, instance, specs: list[dict]) -> list[str]:
    phases = ["prepared"]
    for role in PROFILE_UNIT_ROLES:
        phases.extend((f"unit-removing-{role}", f"unit-removed-{role}"))
    if _host_assigned_workspace(mapping):
        phases.extend(("dropin-removing", "dropin-removed"))
    phases.extend(("units-reloading", "units-removed", "runtime-removing", "runtime-removed",
                   "state-stage-creating", "state-stage-ready"))
    for spec in specs:
        key = spec["key"]
        phases.extend((f"state-moving-{key}", f"state-moved-{key}",
                       f"state-retiring-{key}", f"state-retired-{key}"))
    phases.extend(("state-directories-removing", "state-removed"))
    for role in _profile_account_roles(mapping):
        phases.extend((f"account-marking-{role}", f"account-marked-{role}",
                       f"account-removing-{role}-user", f"account-removed-{role}-user",
                       f"account-removing-{role}-group", f"account-removed-{role}-group"))
    phases.append("accounts-removed")
    return phases


def _remove_run_step(core, mapping: dict, order: list[str], before: str, after: str,
                     action) -> dict:
    phase = mapping["transaction"]["phase"]
    try:
        current_index = order.index(phase)
        before_index, after_index = order.index(before), order.index(after)
    except ValueError as error:
        raise Refused("profile removal journal contains an unsupported phase") from error
    if after_index != before_index + 1:
        raise AssertionError("profile removal step phases must be adjacent")
    if current_index >= after_index:
        return mapping
    if current_index < before_index:
        if current_index != before_index - 1:
            raise Refused("profile removal journal skipped a durable phase")
        mapping = _profile_mapping_update(core, _remove_phase(mapping, before))
    elif current_index != before_index:
        raise Refused("profile removal journal phase is out of order")
    action()
    return _profile_mapping_update(core, _remove_phase(mapping, after))


def _capture_remove_file_identity(path: pathlib.Path, *, expected: bytes,
                                  allow_absent: bool = False) -> dict | None:
    parent = path.parent
    _check_protected_ancestry(parent)
    _require_same_mount(path, parent, label=path.name)
    try:
        parent_fd = _open_directory_nofollow(parent)
    except FileNotFoundError:
        if allow_absent:
            return None
        raise Refused(f"profile-owned file directory is absent: {path.parent.name}")
    except OSError as error:
        raise Refused("profile-owned configuration directory is unsafe") from error
    try:
        try:
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                         dir_fd=parent_fd)
        except FileNotFoundError:
            if allow_absent:
                return None
            raise Refused(f"profile-owned file is unexpectedly absent: {path.name}")
        except OSError as error:
            raise Refused(f"profile-owned file has an unsafe type: {path.name}") from error
        try:
            info = os.fstat(fd)
            digest = hashlib.sha256()
            actual = bytearray()
            while block := os.read(fd, 65536):
                actual.extend(block)
                digest.update(block)
                if len(actual) > 1024 * 1024:
                    raise Refused("profile-owned unit file exceeds its fixed bound")
            current = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
            if ((current.st_dev, current.st_ino) != (info.st_dev, info.st_ino)
                    or not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                    or stat.S_IMODE(info.st_mode) != 0o644 or info.st_nlink != 1
                    or bytes(actual) != expected):
                raise Refused(f"preserving foreign or changed profile-owned file: {path.name}")
            return {"device": info.st_dev, "inode": info.st_ino,
                    "sha256": digest.hexdigest()}
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)


def _capture_profile_unit_files(mapping: dict, instance, *, empty_install: bool) -> dict:
    identities = {}
    unit_root = pathlib.Path("/etc/systemd/system")
    for role in PROFILE_UNIT_ROLES:
        identities[role] = _capture_remove_file_identity(
            unit_root / getattr(instance, f"{role}_unit"),
            expected=_expected_unit_text(instance, role=role), allow_absent=empty_install)
        if empty_install and identities[role] is not None:
            raise Refused("fresh profile install has an unjournaled generated unit file")
    dropin = instance.workspace_dropin
    if not _host_assigned_workspace(mapping):
        if dropin.exists() or dropin.is_symlink() or dropin.parent.exists() or dropin.parent.is_symlink():
            raise Refused("profile without a host workspace has unexpected unit configuration")
        identities["workspace_dropin"] = None
    else:
        identities["workspace_dropin"] = _capture_remove_file_identity(
            dropin, expected=_expected_workspace_dropin(instance), allow_absent=empty_install)
        if identities["workspace_dropin"] is None:
            raise Refused("assigned profile workspace drop-in is unexpectedly absent")
    return identities


def _remove_unlink_exact(path: pathlib.Path, *, expected: bytes, identity: dict | None,
                         allow_absent: bool) -> None:
    parent = path.parent
    _check_protected_ancestry(parent)
    _require_same_mount(path, parent, label=path.name)
    try:
        parent_fd = _open_directory_nofollow(parent)
    except OSError as error:
        if allow_absent and isinstance(error, FileNotFoundError):
            return
        raise Refused("profile-owned configuration directory is unavailable") from error
    try:
        try:
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                         dir_fd=parent_fd)
        except FileNotFoundError:
            if allow_absent:
                return
            raise Refused(f"profile-owned file is unexpectedly absent: {path.name}")
        except OSError as error:
            raise Refused(f"profile-owned file has an unsafe type: {path.name}") from error
        try:
            info = os.fstat(fd)
            if identity is None:
                raise Refused(f"preserving unexpected profile-owned file: {path.name}")
            actual = bytearray()
            while block := os.read(fd, 65536):
                actual.extend(block)
                if len(actual) > 1024 * 1024:
                    raise Refused("profile-owned unit file exceeds its fixed bound")
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                    or stat.S_IMODE(info.st_mode) != 0o644 or info.st_nlink != 1
                    or (info.st_dev, info.st_ino) != (identity["device"], identity["inode"])
                    or hashlib.sha256(actual).hexdigest() != identity["sha256"]
                    or bytes(actual) != expected):
                raise Refused(f"preserving foreign or changed profile-owned file: {path.name}")
            current = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
            if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
                raise Refused(f"profile-owned file changed before removal: {path.name}")
            os.unlink(path.name, dir_fd=parent_fd)
            os.fsync(parent_fd)
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)


def _remove_unit_file(instance, role: str, *, identity: dict | None,
                      allow_absent: bool) -> None:
    unit = getattr(instance, f"{role}_unit")
    _remove_unlink_exact(pathlib.Path("/etc/systemd/system") / unit,
                         expected=_expected_unit_text(instance, role=role),
                         identity=identity,
                         allow_absent=allow_absent)


def _remove_workspace_dropin(instance, mapping: dict, *, identity: dict | None,
                             allow_absent: bool) -> None:
    path = instance.workspace_dropin
    expected = _expected_workspace_dropin(instance)
    if not _host_assigned_workspace(mapping):
        if path.exists() or path.is_symlink() or path.parent.exists() or path.parent.is_symlink():
            raise Refused("profile without a host workspace has unexpected unit configuration")
        return
    if path.exists() or path.is_symlink():
        _remove_unlink_exact(path, expected=expected, identity=identity,
                             allow_absent=allow_absent)
    elif not allow_absent:
        raise Refused("profile workspace drop-in disappeared before removal intent")
    if path.parent.exists() or path.parent.is_symlink():
        _require_same_mount(path.parent, path.parent.parent, label=path.parent.name)
        _safe_root_dir(path.parent, mode=0o755)
        try:
            entries = os.listdir(path.parent)
        except OSError as error:
            raise Refused("profile workspace unit directory cannot be enumerated") from error
        if entries:
            raise Refused("preserving unexpected workspace unit drop-in files")
        os.rmdir(path.parent)
        _fsync_directory(path.parent.parent)


def _stop_deadline_remaining(deadline: float | None, *, action: str) -> float | None:
    """Return remaining shutdown budget, refusing every post-deadline action."""
    if deadline is None:
        return None
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise Refused(f"{action} exceeded the systemd stop deadline")
    return remaining


def _check_profile_jobs(units: tuple[str, ...], *, deadline: float | None = None) -> None:
    _check_unit_jobs(units, action="profile removal", deadline=deadline)


def _check_unit_jobs(units: tuple[str, ...], *, action: str,
                     deadline: float | None = None) -> None:
    remaining = _stop_deadline_remaining(deadline, action=action)
    jobs = subprocess.run(
        ["/usr/bin/systemctl", "list-jobs", "--no-legend", "--no-pager"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True, timeout=10 if remaining is None else min(10, remaining), check=False)
    _stop_deadline_remaining(deadline, action=action)
    if jobs.returncode:
        raise Refused(f"cannot verify systemd jobs during {action}")
    busy = sorted({unit for unit in units
                   if any(unit in line.split() for line in jobs.stdout.splitlines())})
    if busy:
        raise Refused(f"{action} blocked by pending systemd jobs: {', '.join(busy)}")


def _unit_has_pending_job(unit: str, *, deadline: float | None = None) -> bool:
    remaining = _stop_deadline_remaining(
        deadline, action=f"profile pending-job proof ({unit})")
    jobs = subprocess.run(
        ["/usr/bin/systemctl", "list-jobs", "--no-legend", "--no-pager"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True, timeout=10 if remaining is None else min(10, remaining), check=False)
    _stop_deadline_remaining(deadline, action=f"profile pending-job proof ({unit})")
    if jobs.returncode:
        raise Refused("cannot verify pending systemd jobs during profile start handoff")
    return any(unit in line.split() for line in jobs.stdout.splitlines())


def _wait_profile_start_handoff(unit: str) -> tuple[str, bool]:
    deadline = time.monotonic() + 10.0
    while True:
        state = _systemd_state(unit)
        pending = _unit_has_pending_job(unit)
        if state in ("active", "activating", "failed"):
            return state, pending
        if state == "inactive" and not pending:
            return state, False
        if time.monotonic() >= deadline:
            return state, pending
        time.sleep(0.05)


def _systemd_removal_state(unit: str, *, missing_authorized: bool,
                           deadline: float | None = None) -> None:
    values = _query_systemd_unit(unit, deadline=deadline)
    load_state = values.get("LoadState")
    if load_state == "not-found":
        if not missing_authorized:
            raise Refused(f"profile unit was absent before its durable removal intent ({unit})")
        _require_empty_cgroup_tree(
            f"/system.slice/{unit}", unit=unit, deadline=deadline)
        return
    if (load_state != "loaded" or values.get("ActiveState") != "inactive"
            or values.get("MainPID") != "0"):
        raise Refused(f"profile unit remains active, transitioning, or ambiguous ({unit})")
    cgroup = values.get("ControlGroup", "")
    if cgroup:
        _require_empty_cgroup_tree(cgroup, unit=unit, deadline=deadline)


def _query_systemd_unit(unit: str, *, deadline: float | None = None) -> dict[str, str]:
    remaining = _stop_deadline_remaining(
        deadline, action=f"profile systemd state proof ({unit})")
    result = subprocess.run(
        ["/usr/bin/systemctl", "show", "--no-pager", "--property=LoadState",
         "--property=ActiveState", "--property=MainPID", "--property=ControlGroup", unit],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True, timeout=10 if remaining is None else min(10, remaining), check=False)
    _stop_deadline_remaining(deadline, action=f"profile systemd state proof ({unit})")
    if result.returncode:
        raise Refused(f"could not verify profile unit state ({unit})")
    values: dict[str, str] = {}
    for line in result.stdout.splitlines():
        key, separator, value = line.partition("=")
        if not separator or key in values:
            raise Refused(f"profile unit state response is malformed ({unit})")
        values[key] = value
    if set(values) != {"LoadState", "ActiveState", "MainPID", "ControlGroup"}:
        raise Refused(f"profile unit state response is incomplete ({unit})")
    return values


def _systemd_unit_absent(unit: str) -> None:
    values = _query_systemd_unit(unit)
    if values["LoadState"] != "not-found":
        raise Refused(
            f"profile unit remains installed or is masked after removal ({unit})")
    if (values["ActiveState"] != "inactive" or values["MainPID"] != "0"
            or values["ControlGroup"]):
        raise Refused(f"absent profile unit remains active or ambiguous after removal ({unit})")
    _require_empty_cgroup_tree(f"/system.slice/{unit}", unit=unit)


def _profile_cgroup_cap_bytes(instance) -> int:
    return (instance.memory_mib + PROFILE_CGROUP_OVERHEAD_MIB) * 1024 * 1024


def _host_memory_bytes() -> tuple[int, int]:
    try:
        payload = pathlib.Path("/proc/meminfo").read_text(encoding="ascii")
    except OSError as error:
        raise Refused("host memory availability is unavailable for profile admission") from error
    if len(payload) > 1024 * 1024:
        raise Refused("host memory report exceeds its fixed profile-admission bound")
    values: dict[str, int] = {}
    for line in payload.splitlines():
        key, separator, rest = line.partition(":")
        if key not in ("MemTotal", "MemAvailable"):
            continue
        match = re.fullmatch(r"\s*([0-9]+)\s+kB\s*", rest)
        if not separator or match is None or key in values:
            raise Refused("host MemTotal/MemAvailable report is malformed")
        kib = int(match.group(1))
        if not 0 < kib <= 2**63 // 1024:
            raise Refused("host MemTotal/MemAvailable value is outside its fixed range")
        values[key] = kib * 1024
    if set(values) != {"MemTotal", "MemAvailable"} or values["MemAvailable"] > values["MemTotal"]:
        raise Refused("host MemTotal/MemAvailable data is missing or ambiguous")
    return values["MemTotal"], values["MemAvailable"]


def _open_cgroup_directory(cgroup: str, *, unit: str) -> int | None:
    parsed = pathlib.PurePosixPath(cgroup)
    if (not parsed.is_absolute() or ".." in parsed.parts
            or any(part in ("", ".") for part in parsed.parts[1:])):
        raise Refused(f"profile unit has an invalid memory cgroup ({unit})")
    try:
        current_fd = os.open("/sys/fs/cgroup", os.O_RDONLY | os.O_DIRECTORY
                             | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise Refused("host cgroup v2 hierarchy is unavailable") from error
    try:
        for component in parsed.parts[1:]:
            try:
                next_fd = os.open(component, os.O_RDONLY | os.O_DIRECTORY
                                  | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=current_fd)
            except FileNotFoundError:
                return None
            except OSError as error:
                raise Refused(f"profile memory cgroup path is unsafe ({unit})") from error
            os.close(current_fd)
            current_fd = next_fd
        result = current_fd
        current_fd = -1
        return result
    finally:
        if current_fd >= 0:
            os.close(current_fd)


def _read_cgroup_integer(directory_fd: int, filename: str, *, unit: str) -> int:
    try:
        fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                     dir_fd=directory_fd)
    except OSError as error:
        raise Refused(f"profile memory cgroup data is unavailable ({unit})") from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise Refused(f"profile memory cgroup data has an unsafe type ({unit})")
        payload = os.read(fd, 129)
        if len(payload) > 128:
            raise Refused(f"profile memory cgroup data exceeds its bound ({unit})")
    finally:
        os.close(fd)
    match = re.fullmatch(rb"([0-9]+)\n?", payload)
    if match is None:
        raise Refused(f"profile memory cgroup data is malformed ({unit})")
    value = int(match.group(1))
    if not 0 <= value <= 2**63 - 1:
        raise Refused(f"profile memory cgroup value is outside its fixed range ({unit})")
    return value


def _profile_cgroup_memory(instance, *, expected_cap: int,
                           state: str) -> tuple[int, int] | None:
    unit = instance.vm_unit
    values = _query_systemd_unit(unit)
    if values["LoadState"] != "loaded":
        raise Refused(f"profile VM unit is not loaded for memory admission ({unit})")
    if state != values["ActiveState"]:
        raise Refused(f"profile VM state changed during memory admission ({unit})")
    cgroup = values["ControlGroup"]
    if not cgroup:
        if state == "failed":
            return None
        if state in ("inactive", "not-found"):
            return None
        raise Refused(f"profile VM cgroup is unavailable during memory admission ({unit})")
    directory_fd = _open_cgroup_directory(cgroup, unit=unit)
    if directory_fd is None:
        if state == "failed":
            return None
        raise Refused(f"profile VM cgroup disappeared during memory admission ({unit})")
    try:
        cap = _read_cgroup_integer(directory_fd, "memory.max", unit=unit)
        current = _read_cgroup_integer(directory_fd, "memory.current", unit=unit)
    finally:
        os.close(directory_fd)
    if cap != expected_cap:
        raise Refused(f"profile VM cgroup cap differs from its configuration ({unit})")
    return cap, min(current, cap)


def _singleton_start_blockers() -> list[str]:
    blockers: list[str] = []
    for unit in SINGLETON_UNITS:
        values = _query_systemd_unit(unit)
        if values["LoadState"] not in ("loaded", "not-found"):
            blockers.append(f"{unit} ({values['LoadState']})")
        elif values["ActiveState"] in ("active", "activating", "deactivating", "reloading"):
            blockers.append(f"{unit} ({values['ActiveState']})")
    try:
        _check_unit_jobs(SINGLETON_UNITS, action="named-profile admission")
    except Refused as error:
        blockers.append(str(error))
    return blockers


def _singleton_start_guard() -> None:
    """Reject a fixed singleton component start while any named profile is busy."""
    if os.geteuid() != 0:
        raise Refused("fixed singleton start guard requires the signed root helper")
    _verify_control_manifest(required=True)
    maintenance_fd = _take_maintenance_lock(exclusive=False)
    catalog_fd = None
    admission_fd = None
    try:
        catalog_fd = _take_existing_profile_catalog_lock()
        admission_fd = _take_host_admission_lock(exclusive=False)
        core = _core()
        mappings = _profile_catalog_mappings()
        active: list[str] = []
        known_units: list[str] = []
        for name, mapping in mappings.items():
            if mapping["state"] not in ("ready", "unprovisioned"):
                active.append(f"{name} ({mapping['state']})")
                continue
            try:
                instance = core.instance_from_mapping(mapping, require_ready=False)
            except core.Refused as error:
                raise Refused("profile catalog contains an invalid admission identity") from error
            units = _profile_unit_names(instance)
            known_units.extend(units)
            for unit in units:
                state = _systemd_state(unit)
                if state in ("active", "activating", "deactivating", "reloading"):
                    active.append(f"{name} ({unit} {state})")
        try:
            _check_unit_jobs(tuple(known_units), action="fixed singleton admission")
        except Refused as error:
            active.append(str(error))
        if active:
            raise Refused("fixed singleton start blocked by named profiles: "
                          + "; ".join(sorted(set(active))))
        print("fixed_singleton_admission=PASS", flush=True)
    finally:
        for fd in (admission_fd, catalog_fd, maintenance_fd):
            if fd is not None:
                os.close(fd)


def _admit_profile_start(core, requested_mapping: dict, requested_instance) -> None:
    if _profile_update_is_pending(requested_instance):
        raise Refused("profile start is blocked by a pending managed-component update; "
                      "retry the same `lab vm update --sha` before starting")
    blockers = _singleton_start_blockers()
    if blockers:
        raise Refused("named profile start blocked by fixed singleton: " + "; ".join(blockers))

    mappings = _profile_catalog_mappings()
    _require_profile_workspace_reservations_resolved(mappings)
    known_profile_units = list(_profile_unit_names(requested_instance))
    for profile_name, profile_mapping in mappings.items():
        if profile_name == requested_mapping["name"]:
            continue
        if profile_mapping["state"] not in ("ready", "unprovisioned"):
            raise Refused(f"profile admission blocked by incomplete profile {profile_name}")
        profile_instance = core.instance_from_mapping(profile_mapping, require_ready=False)
        known_profile_units.extend(_profile_unit_names(profile_instance))
    _check_unit_jobs(tuple(known_profile_units), action="named-profile admission")
    try:
        mem_total, mem_available = _host_memory_bytes()
    except Refused:
        raise
    requested_cap = _profile_cgroup_cap_bytes(requested_instance)
    active_caps = 0
    active_headroom = 0
    active_names: list[str] = []
    for name, mapping in mappings.items():
        if name == requested_mapping["name"]:
            continue
        if mapping["state"] not in ("ready", "unprovisioned"):
            raise Refused(f"profile admission blocked by incomplete profile {name}")
        instance = core.instance_from_mapping(mapping, require_ready=False)
        values = _query_systemd_unit(instance.vm_unit)
        if values["LoadState"] != "loaded":
            raise Refused(f"profile admission cannot verify VM unit for {name}")
        state = values["ActiveState"]
        if state not in ("active", "activating", "deactivating", "failed"):
            if state not in ("inactive",):
                raise Refused(f"profile admission found ambiguous VM state for {name}: {state}")
            continue
        memory = _profile_cgroup_memory(
            instance, expected_cap=_profile_cgroup_cap_bytes(instance), state=state)
        if memory is None:
            continue
        cap, current = memory
        active_caps += cap
        active_headroom += cap - current
        active_names.append(name)

    if active_caps + requested_cap > mem_total:
        names = ", ".join(active_names) or "none"
        raise Refused(
            f"profile memory admission exceeds MemTotal; active profiles: {names}; "
            f"requested cap: {requested_cap} bytes")
    required = requested_cap + active_headroom + PROFILE_HOST_RESERVE_BYTES
    if mem_available < required:
        names = ", ".join(active_names) or "none"
        raise Refused(
            f"profile memory admission needs {required} available bytes but MemAvailable is "
            f"{mem_available}; active profiles: {names}")


def _require_empty_cgroup_tree(cgroup: str, *, unit: str,
                               deadline: float | None = None) -> None:
    parsed = pathlib.PurePosixPath(cgroup)
    if (not parsed.is_absolute() or ".." in parsed.parts
            or any(part in ("", ".") for part in parsed.parts[1:])):
        raise Refused(f"profile unit has an invalid cgroup ({unit})")
    action = f"profile unit cgroup proof ({unit})"
    _stop_deadline_remaining(deadline, action=action)
    try:
        root_fd = os.open("/sys/fs/cgroup", os.O_RDONLY | os.O_DIRECTORY
                          | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise Refused(f"cannot inspect profile unit cgroup ({unit})") from error
    current_fd = root_fd
    opened: list[int] = []
    try:
        _stop_deadline_remaining(deadline, action=action)
        for component in parsed.parts[1:]:
            _stop_deadline_remaining(deadline, action=action)
            try:
                current_fd = os.open(component, os.O_RDONLY | os.O_DIRECTORY
                                     | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=current_fd)
            except FileNotFoundError:
                _stop_deadline_remaining(deadline, action=action)
                return
            except OSError as error:
                raise Refused(f"profile unit cgroup has an unsafe path ({unit})") from error
            opened.append(current_fd)
            _stop_deadline_remaining(deadline, action=action)
        pending = [current_fd]
        visited = 0
        while pending:
            _stop_deadline_remaining(deadline, action=action)
            directory_fd = pending.pop()
            visited += 1
            if visited > 4096:
                raise Refused(f"profile unit cgroup tree exceeds its fixed bound ({unit})")
            _stop_deadline_remaining(deadline, action=action)
            try:
                procs_fd = os.open("cgroup.procs", os.O_RDONLY | os.O_NOFOLLOW
                                   | os.O_CLOEXEC, dir_fd=directory_fd)
            except FileNotFoundError:
                raise Refused(f"profile unit cgroup process list is unavailable ({unit})")
            except OSError as error:
                raise Refused(f"profile unit cgroup process list is unsafe ({unit})") from error
            try:
                _stop_deadline_remaining(deadline, action=action)
                pids = os.read(procs_fd, 1024 * 1024 + 1)
            finally:
                os.close(procs_fd)
            _stop_deadline_remaining(deadline, action=action)
            if len(pids) > 1024 * 1024 or pids.strip():
                raise Refused(f"profile unit cgroup still has processes ({unit})")
            try:
                names = os.listdir(directory_fd)
            except OSError as error:
                raise Refused(f"profile unit cgroup changed during inspection ({unit})") from error
            _stop_deadline_remaining(deadline, action=action)
            for name in names:
                _stop_deadline_remaining(deadline, action=action)
                try:
                    info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                except OSError as error:
                    raise Refused(f"profile unit cgroup changed during inspection ({unit})") from error
                _stop_deadline_remaining(deadline, action=action)
                if stat.S_ISLNK(info.st_mode):
                    raise Refused(f"profile unit cgroup contains a symbolic link ({unit})")
                if stat.S_ISDIR(info.st_mode):
                    _stop_deadline_remaining(deadline, action=action)
                    try:
                        child_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY
                                           | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory_fd)
                    except OSError as error:
                        raise Refused(f"profile unit cgroup changed during inspection ({unit})") from error
                    opened.append(child_fd)
                    _stop_deadline_remaining(deadline, action=action)
                    pending.append(child_fd)
    finally:
        for fd in reversed(opened):
            os.close(fd)
        os.close(root_fd)


def _require_removal_units_stopped(mapping: dict, instance, order: list[str]) -> None:
    current = order.index(mapping["transaction"]["phase"])
    for role in PROFILE_UNIT_ROLES:
        intent = order.index(f"unit-removing-{role}")
        unit = getattr(instance, f"{role}_unit")
        identity = mapping["transaction"]["unit_files"][role]
        missing_authorized = (
            mapping["transaction"]["source_state"] == "empty-install"
            or identity is not None and current >= intent)
        _systemd_removal_state(unit, missing_authorized=missing_authorized)
    _check_profile_jobs(_profile_unit_names(instance))
    _assert_profile_ports_unbound(instance)


def _assert_profile_ports_unbound(
        instance, *, deadline: float | None = None,
        expected_ports: tuple[int, int, int] | None = None) -> None:
    if expected_ports is None:
        ports = (instance.ssh_port, instance.proxy_port, instance.metrics_port)
    else:
        ports = expected_ports
    expected_ports = set(ports)
    observed: set[int] = set()
    for table in (pathlib.Path("/proc/net/tcp"), pathlib.Path("/proc/net/tcp6")):
        _stop_deadline_remaining(deadline, action="profile endpoint proof")
        try:
            lines = table.read_text(encoding="ascii").splitlines()
        except OSError as error:
            raise Refused("cannot verify profile TCP endpoint listeners") from error
        _stop_deadline_remaining(deadline, action="profile endpoint proof")
        if not lines or not lines[0].lstrip().startswith("sl"):
            raise Refused("profile TCP endpoint table is malformed")
        for line in lines[1:]:
            fields = line.split()
            if len(fields) < 4 or ":" not in fields[1]:
                raise Refused("profile TCP endpoint table contains a malformed row")
            try:
                port = int(fields[1].rsplit(":", 1)[1], 16)
            except ValueError as error:
                raise Refused("profile TCP endpoint table contains an invalid port") from error
            if port in expected_ports and fields[3] == "0A":
                observed.add(port)
    if observed:
        port = min(observed)
        raise Refused(f"profile endpoint {port} still has a listening TCP socket")


def _remove_runtime_tree(mapping: dict, instance) -> None:
    root = RUNTIME_ROOT / instance.name
    if not (root.exists() or root.is_symlink()):
        return
    _safe_root_dir(RUNTIME_ROOT, mode=0o755)
    _safe_root_dir(root, mode=0o711)
    _require_same_mount(root, RUNTIME_ROOT, label=instance.name)
    owner = pwd.getpwuid(mapping["owner_uid"])
    vm = pwd.getpwnam(instance.vm_user)
    proxy = pwd.getpwnam(instance.proxy_user)
    if instance.workspace_runtime.exists():
        _ensure_workspace_runtime_dir(instance)
    control_gid = grp.getgrnam("lm-vm-control").gr_gid
    expected = {
        "vm": (vm.pw_uid, vm.pw_gid, 0o700),
        "proxy": (proxy.pw_uid, proxy.pw_gid, 0o700),
        "workspace": (0, control_gid, 0o750),
        "readiness": (owner.pw_uid, owner.pw_gid, 0o700),
    }
    try:
        children = set(os.listdir(root))
    except OSError as error:
        raise Refused("profile runtime directory cannot be inspected") from error
    if not children <= set(expected):
        raise Refused("profile runtime contains unknown directories")
    readiness = _profile_readiness_runtime(instance)
    for name in children:
        uid, gid, mode = expected[name]
        _safe_root_dir(root / name, uid=uid, gid=gid, mode=mode)
        _require_same_mount(root / name, root, label=f"runtime/{name}")
    for path in (instance.qmp_socket, instance.metrics_socket, instance.proxy_port_file,
                 instance.workspace_socket, pathlib.Path(str(instance.workspace_socket) + ".pid"),
                 readiness / "identity", readiness / "known_hosts"):
        if path.exists() or path.is_symlink():
            _require_same_mount(path, path.parent, label=f"runtime/{path.name}")

    if instance.proxy_runtime.exists():
        _cleanup_proxy_port_file(instance)
    if instance.qmp_runtime.exists():
        _cleanup_metrics_socket(instance)
        _cleanup_qmp_socket(instance)
    if instance.workspace_runtime.exists():
        _cleanup_workspace_socket(instance)
    if readiness.exists():
        _remove_readiness_credentials(readiness, expected_uid=owner.pw_uid,
                                      expected_gid=owner.pw_gid)
    for name in sorted(children):
        directory = root / name
        try:
            if os.listdir(directory):
                raise Refused(f"profile runtime directory contains unrecognized state: {name}")
            os.rmdir(directory)
        except OSError as error:
            raise Refused(f"profile runtime directory could not be safely removed: {name}") from error
    try:
        os.rmdir(root)
        _fsync_directory(RUNTIME_ROOT)
    except OSError as error:
        raise Refused("profile runtime root could not be safely removed") from error


def _remove_state_stage(mapping: dict, instance, specs: list[dict], stage: pathlib.Path) -> None:
    expected_stage = f".remove-{mapping['transaction']['transaction_id']}"
    if stage.name != expected_stage:
        raise Refused("profile removal stage name differs from its journal")
    root = instance.state_root
    _safe_root_dir(root, mode=0o711)
    _require_same_mount(root, STATE_ROOT, label=instance.name)
    vm_user = pwd.getpwnam(instance.vm_user)
    owner = pwd.getpwuid(mapping["owner_uid"])
    _safe_root_dir(instance.vm_state, uid=vm_user.pw_uid, gid=instance.vm_gid, mode=0o700)
    _safe_root_dir(instance.client_state, uid=owner.pw_uid, gid=owner.pw_gid, mode=0o700)
    _require_same_mount(instance.vm_state, root, label=f"{instance.name}/vm")
    _require_same_mount(instance.client_state, root, label=f"{instance.name}/client")
    if stage.exists() or stage.is_symlink():
        _safe_root_dir(stage, mode=0o700)
        _require_same_mount(stage, root, label=f"{instance.name}/remove-stage")
    else:
        raise Refused("profile removal state stage is missing")
    if set(os.listdir(root)) - {"vm", "client", expected_stage}:
        raise Refused("profile state root contains unknown removal objects")
    expected_vm = {spec["path"].name for spec in specs if spec["path"].parent == instance.vm_state}
    expected_client = {spec["path"].name for spec in specs
                       if spec["path"].parent == instance.client_state}
    vm_entries = set(os.listdir(instance.vm_state))
    client_entries = set(os.listdir(instance.client_state))
    stage_entries = set(os.listdir(stage))
    if (not vm_entries <= expected_vm or not client_entries <= expected_client
            or not stage_entries <= {spec["key"] for spec in specs}):
        raise Refused("profile state contains unknown removal artifacts")


def _remove_state_artifact_move(mapping: dict, instance, spec: dict,
                                specs: list[dict], stage: pathlib.Path,
                                core) -> None:
    _remove_state_stage(mapping, instance, specs, stage)
    source = spec["path"]
    staged = stage / spec["key"]
    _require_same_mount(source, source.parent, label=spec["key"])
    source_exists = source.exists() or source.is_symlink()
    staged_exists = staged.exists() or staged.is_symlink()
    if source_exists and staged_exists:
        raise Refused("profile removal found duplicate source and staged artifacts")
    if not source_exists and not staged_exists:
        raise Refused(f"profile removal lost an authorized artifact: {spec['key']}")
    candidate = source if source_exists else staged
    _verify_reset_artifact(
        candidate, {**spec, "base_path": instance.base_path}, core)
    if source_exists:
        _require_same_mount(source.parent, stage, label=spec["key"])
        source_fd = os.open(source.parent, os.O_RDONLY | os.O_DIRECTORY
                            | os.O_NOFOLLOW | os.O_CLOEXEC)
        stage_fd = os.open(stage, os.O_RDONLY | os.O_DIRECTORY
                           | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            _rename_noreplace(source_fd, source.name, stage_fd, spec["key"])
            os.fsync(source_fd)
            os.fsync(stage_fd)
        finally:
            os.close(source_fd)
            os.close(stage_fd)
    _verify_reset_artifact(staged, {**spec, "base_path": instance.base_path}, core)


def _remove_state_artifact_retire(mapping: dict, instance, spec: dict,
                                  stage: pathlib.Path, core) -> None:
    staged = stage / spec["key"]
    _require_same_mount(staged, stage, label=spec["key"])
    if not (staged.exists() or staged.is_symlink()):
        return  # The durable state-retiring-* intent permits post-unlink recovery.
    verified = _verify_reset_artifact(
        staged, {**spec, "base_path": instance.base_path}, core)
    parent_fd = os.open(stage, os.O_RDONLY | os.O_DIRECTORY
                        | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        current = os.stat(spec["key"], dir_fd=parent_fd, follow_symlinks=False)
        if (current.st_dev, current.st_ino) != (verified.st_dev, verified.st_ino):
            raise Refused("profile removal artifact changed before retirement")
        os.unlink(spec["key"], dir_fd=parent_fd)
        os.fsync(parent_fd)
    finally:
        os.close(parent_fd)


def _remove_state_directories(mapping: dict, instance, stage: pathlib.Path) -> None:
    root = instance.state_root
    if not (root.exists() or root.is_symlink()):
        return  # The durable state-directories-removing intent permits recovery.
    _safe_root_dir(root, mode=0o711)
    _require_same_mount(root, STATE_ROOT, label=instance.name)
    for directory in (instance.client_state, instance.vm_state, stage):
        if not (directory.exists() or directory.is_symlink()):
            continue
        _require_same_mount(directory, root, label=directory.name)
        if directory == stage:
            _safe_root_dir(directory, mode=0o700)
        else:
            if directory == instance.client_state:
                uid = mapping["owner_uid"]
                gid = pwd.getpwuid(mapping["owner_uid"]).pw_gid
            else:
                uid, gid = instance.vm_uid, instance.vm_gid
            _safe_root_dir(directory, uid=uid, gid=gid, mode=0o700)
        if os.listdir(directory):
            raise Refused("profile state directory contains files after journaled artifact removal")
        os.rmdir(directory)
        _fsync_directory(root)
    try:
        if os.listdir(root):
            raise Refused("profile state root contains unexpected entries during removal")
        os.rmdir(root)
        _fsync_directory(STATE_ROOT)
    except FileNotFoundError:
        pass


def _verify_removal_account(mapping: dict, instance, role: str, *, marker_only: bool,
                            allow_blank_marker: bool = True) -> None:
    record = mapping["accounts"][role]
    marker = _profile_account_marker(mapping["owner_uid"], mapping["name"], role)
    expected_home = str(instance.vm_state) if role == "vm" else "/var/empty"
    try:
        pwd.getpwnam(record["name"])
    except KeyError:
        if marker_only:
            raise Refused(f"profile {role} account disappeared before its removal intent")
        return
    _verify_profile_account_identity(
        record["name"], record["uid"], record["gid"], expected_home, marker,
        allow_blank_marker=allow_blank_marker)


def _mark_removal_account(mapping: dict, instance, role: str) -> None:
    _verify_removal_account(mapping, instance, role, marker_only=True)
    record = mapping["accounts"][role]
    marker = _profile_account_marker(mapping["owner_uid"], mapping["name"], role)
    user = pwd.getpwnam(record["name"])
    if user.pw_gecos == marker:
        return
    if user.pw_gecos != "":
        raise Refused(f"profile {role} account marker is foreign")
    result = subprocess.run(
        ["/usr/sbin/usermod", "--comment", marker, record["name"]],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, timeout=20, check=False)
    if result.returncode:
        raise Refused(f"could not mark the verified generated {role} service account")
    _verify_removal_account(mapping, instance, role, marker_only=True,
                            allow_blank_marker=False)


def _remove_service_user(mapping: dict, instance, role: str) -> None:
    record = mapping["accounts"][role]
    try:
        user = pwd.getpwnam(record["name"])
    except KeyError:
        return
    marker = _profile_account_marker(mapping["owner_uid"], mapping["name"], role)
    _verify_removal_account(mapping, instance, role, marker_only=False,
                            allow_blank_marker=False)
    if user.pw_gecos != marker:
        raise Refused(f"profile {role} account lacks its durable removal marker")
    result = subprocess.run(["/usr/sbin/userdel", record["name"]],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=20, check=False)
    if result.returncode:
        raise Refused(f"could not remove the verified generated {role} account")
    try:
        pwd.getpwnam(record["name"])
    except KeyError:
        return
    raise Refused(f"generated {role} account remains after userdel")


def _remove_service_group(mapping: dict, role: str) -> None:
    record = mapping["accounts"][role]
    try:
        group = grp.getgrnam(record["name"])
    except KeyError:
        return
    if group.gr_gid != record["gid"] or group.gr_gid < 1 or group.gr_gid >= 1000:
        raise Refused(f"profile {role} service group was reassigned")
    if any(item.pw_gid == record["gid"] for item in pwd.getpwall()):
        raise Refused(f"profile {role} service group is still a primary group")
    if set(group.gr_mem) - {record["name"]}:
        raise Refused(f"profile {role} service group has foreign members")
    result = subprocess.run(["/usr/sbin/groupdel", record["name"]],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=20, check=False)
    if result.returncode:
        raise Refused(f"could not remove the verified generated {role} group")
    try:
        grp.getgrnam(record["name"])
    except KeyError:
        return
    raise Refused(f"generated {role} group remains after groupdel")


def _remove_account_absent(mapping: dict) -> None:
    for role in _profile_account_roles(mapping):
        record = mapping["accounts"][role]
        try:
            pwd.getpwnam(record["name"])
        except KeyError:
            pass
        else:
            raise Refused(f"generated {role} service account remains after removal")
        try:
            grp.getgrnam(record["name"])
        except KeyError:
            pass
        else:
            raise Refused(f"generated {role} service group remains after removal")
        for lookup, label in ((pwd.getpwuid, "UID"), (grp.getgrgid, "GID")):
            try:
                existing = lookup(record["uid"] if label == "UID" else record["gid"])
            except KeyError:
                continue
            raise Refused(f"removed profile {role} service {label} was reassigned to {existing[0]}")


def _remove_profile_components(core, mapping: dict, instance, *,
                               expected_profile_identity: dict | None = None) -> dict:
    specs = _profile_provisioning_specs(mapping, instance) if mapping["provisioning"] else []
    transaction = mapping.get("transaction")
    disk_identity = (
        transaction.get("cleanup_disk_identity")
        if isinstance(transaction, dict) else None)
    if expected_profile_identity is not None:
        receipt_disk = _validate_profile_cleanup_identity(expected_profile_identity)["disk"]
        if disk_identity is not None and disk_identity != receipt_disk:
            raise Refused("profile cleanup disk identity differs from its removal journal")
        disk_identity = receipt_disk
    if disk_identity is not None:
        disk_spec = next((spec for spec in specs if spec["key"] == "disk"), None)
        if (disk_spec is None
                or (disk_spec["record"].get("device"), disk_spec["record"].get("inode"))
                != (disk_identity["device"], disk_identity["inode"])):
            raise Refused("profile cleanup disk identity differs from its removal journal")
        disk_spec["require_record_identity"] = True
    order = _remove_phase_order(mapping, instance, specs)
    if mapping["transaction"]["phase"] not in order:
        raise Refused("profile removal journal contains an unsupported phase")
    _require_removal_units_stopped(mapping, instance, order)

    for role in PROFILE_UNIT_ROLES:
        before, after = f"unit-removing-{role}", f"unit-removed-{role}"
        mapping = _remove_run_step(
            core, mapping, order, before, after,
            lambda role=role, before=before: _remove_unit_file(
                instance, role, identity=mapping["transaction"]["unit_files"][role],
                allow_absent=mapping["transaction"]["phase"] == before))
    if _host_assigned_workspace(mapping):
        mapping = _remove_run_step(
            core, mapping, order, "dropin-removing", "dropin-removed",
            lambda: _remove_workspace_dropin(
                instance, mapping,
                identity=mapping["transaction"]["unit_files"]["workspace_dropin"],
                allow_absent=(
                    mapping["transaction"]["phase"] == "dropin-removing")))
    def reload_units() -> None:
        result = subprocess.run(
            ["/usr/bin/systemctl", "daemon-reload"], stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=30, check=False)
        if result.returncode:
            raise Refused("systemd daemon-reload failed during profile removal")

    mapping = _remove_run_step(
        core, mapping, order, "units-reloading", "units-removed",
        reload_units)
    if mapping["transaction"]["phase"] in ("units-removed",) or order.index(
            mapping["transaction"]["phase"]) >= order.index("units-removed"):
        _assert_profile_unit_files_absent(instance, mapping)
        for role in PROFILE_UNIT_ROLES:
            _systemd_unit_absent(getattr(instance, f"{role}_unit"))
        _check_profile_jobs(_profile_unit_names(instance))

    mapping = _remove_run_step(
        core, mapping, order, "runtime-removing", "runtime-removed",
        lambda: _remove_runtime_tree(mapping, instance))

    transaction_id = mapping["transaction"]["transaction_id"]
    stage = instance.state_root / f".remove-{transaction_id}"

    def create_state_stage() -> None:
        if stage.exists() or stage.is_symlink():
            _safe_root_dir(stage, mode=0o700)
        else:
            _mkdir(stage, mode=0o700)
            _fsync_directory(instance.state_root)

    mapping = _remove_run_step(
        core, mapping, order, "state-stage-creating", "state-stage-ready",
        create_state_stage)
    for spec in specs:
        key = spec["key"]
        mapping = _remove_run_step(
            core, mapping, order, f"state-moving-{key}", f"state-moved-{key}",
            lambda spec=spec: _remove_state_artifact_move(
                mapping, instance, spec, specs, stage, core))
        mapping = _remove_run_step(
            core, mapping, order, f"state-retiring-{key}", f"state-retired-{key}",
            lambda spec=spec: _remove_state_artifact_retire(
                mapping, instance, spec, stage, core))
    mapping = _remove_run_step(
        core, mapping, order, "state-directories-removing", "state-removed",
        lambda: _remove_state_directories(mapping, instance, stage))

    account_roles = _profile_account_roles(mapping)
    for role in account_roles:
        mapping = _remove_run_step(
            core, mapping, order, f"account-marking-{role}", f"account-marked-{role}",
            lambda role=role: _mark_removal_account(mapping, instance, role))
        mapping = _remove_run_step(
            core, mapping, order, f"account-removing-{role}-user",
            f"account-removed-{role}-user",
            lambda role=role: _remove_service_user(mapping, instance, role))
        mapping = _remove_run_step(
            core, mapping, order, f"account-removing-{role}-group",
            f"account-removed-{role}-group",
            lambda role=role: _remove_service_group(mapping, role))
    _remove_account_absent(mapping)
    mapping = _remove_run_step(
        core, mapping, order, f"account-removed-{account_roles[-1]}-group",
        "accounts-removed", lambda: None)
    return mapping


def _validate_profile_cleanup_identity(expected: object) -> dict:
    roles = {"vm", "proxy", "workspace", "metrics"}
    required_keys = {"generation", "runtime_sha", "units", "disk", "catalog", "ports"}
    if (type(expected) is not dict
            or set(expected) != required_keys
            or not isinstance(expected.get("generation"), str)
            or re.fullmatch(
                r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                expected["generation"]) is None
            or not isinstance(expected.get("runtime_sha"), str)
            or re.fullmatch(r"[0-9a-f]{40}", expected["runtime_sha"]) is None
            or type(expected.get("disk")) is not dict
            or set(expected["disk"]) != {"device", "inode"}
            or type(expected["disk"]["device"]) is not int
            or expected["disk"]["device"] < 0
            or type(expected["disk"]["inode"]) is not int
            or expected["disk"]["inode"] <= 0
            or type(expected.get("units")) is not dict
            or set(expected["units"]) != roles):
        raise Refused("profile cleanup identity has a malformed schema")
    catalog = expected["catalog"]
    if (type(catalog) is not dict or set(catalog) != {"device", "inode"}
            or type(catalog["device"]) is not int or catalog["device"] < 0
            or type(catalog["inode"]) is not int or catalog["inode"] <= 0):
        raise Refused("profile cleanup identity has malformed catalog metadata")
    ports = expected["ports"]
    if (type(ports) is not dict or set(ports) != {"ssh", "proxy", "metrics"}
            or any(type(ports[key]) is not int for key in ("ssh", "proxy", "metrics"))
            or not 22223 <= ports["ssh"] <= 23220
            or (ports["ssh"] - 22223) % 3 != 0
            or ports["proxy"] != ports["ssh"] + 1
            or ports["metrics"] != ports["ssh"] + 2):
        raise Refused("profile cleanup identity has malformed port metadata")
    for role in roles:
        row = expected["units"][role]
        if (type(row) is not dict or set(row) != {"name", "identity"}
                or not isinstance(row["name"], str)
                or type(row["identity"]) is not dict
                or set(row["identity"]) != {"device", "inode", "sha256"}
                or type(row["identity"]["device"]) is not int
                or row["identity"]["device"] < 0
                or type(row["identity"]["inode"]) is not int
                or row["identity"]["inode"] <= 0
                or not isinstance(row["identity"]["sha256"], str)
                or re.fullmatch(r"[0-9a-f]{64}", row["identity"]["sha256"]) is None):
            raise Refused("profile cleanup identity has malformed unit metadata")
    return expected


def _require_profile_cleanup_catalog_identity(
        name: str, identity: dict, *, catalog_fd: int | None = None) -> None:
    """Bind a receipt to the exact profile directory when that pin is present."""
    catalog = identity.get("catalog")
    if catalog is None:
        raise Refused("profile cleanup identity has no catalog directory pin")
    try:
        if catalog_fd is None:
            info = os.stat(MAPPING_ROOT / name, follow_symlinks=False)
        else:
            root = os.fstat(catalog_fd)
            current_root = os.stat(MAPPING_ROOT, follow_symlinks=False)
            if (root.st_dev, root.st_ino) != (current_root.st_dev, current_root.st_ino):
                raise Refused("profile catalog changed during cleanup verification")
            info = os.stat(name, dir_fd=catalog_fd, follow_symlinks=False)
    except OSError as error:
        raise Refused("profile cleanup catalog directory is unavailable") from error
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
            or stat.S_IMODE(info.st_mode) != 0o700
            or (info.st_dev, info.st_ino) != (catalog["device"], catalog["inode"])):
        raise Refused("profile cleanup identity no longer matches its catalog directory")


def _verify_profile_cleanup_unit_file_identities(
        instance, identity: dict, *, deadline: float | None = None) -> None:
    """Verify receipt-pinned unit bytes without requiring unrelated control assets."""
    _check_protected_ancestry(PROFILE_UNIT_DIRECTORY)
    for role in ("vm", "proxy", "workspace", "metrics"):
        _stop_deadline_remaining(
            deadline, action="profile cleanup unit identity verification")
        unit = getattr(instance, f"{role}_unit")
        row = identity["units"][role]
        if row["name"] != unit:
            raise Refused("profile cleanup identity no longer matches its unit graph")
        path = PROFILE_UNIT_DIRECTORY / unit
        try:
            fd = os.open(
                path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError as error:
            raise Refused("profile cleanup identity unit is unavailable") from error
        try:
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_gid != 0
                    or stat.S_IMODE(before.st_mode) != 0o644 or before.st_nlink != 1
                    or (before.st_dev, before.st_ino)
                    != (row["identity"]["device"], row["identity"]["inode"])):
                raise Refused("profile cleanup identity no longer matches its unit file")
            payload = _read_profile_unit_fd(fd, deadline=deadline)
            after = os.fstat(fd)
            current = os.stat(path, follow_symlinks=False)
            if ((after.st_dev, after.st_ino, after.st_size)
                    != (before.st_dev, before.st_ino, before.st_size)
                    or (current.st_dev, current.st_ino)
                    != (before.st_dev, before.st_ino)
                    or hashlib.sha256(payload).hexdigest() != row["identity"]["sha256"]):
                raise Refused("profile cleanup identity unit changed while it was checked")
        finally:
            os.close(fd)
        _stop_deadline_remaining(
            deadline, action="profile cleanup unit identity verification")


def _profile_cleanup_expected_workspace_dropin(instance, mapping: dict) -> bytes | None:
    """Render the shutdown-only workspace drop-in without loading reporters."""
    if not _host_assigned_workspace(mapping):
        return None
    raw_path = str(instance.workspace_path)
    allowed = frozenset(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-")
    if (not raw_path.startswith("/") or any(character not in allowed for character in raw_path)):
        raise Refused("profile cleanup workspace path cannot be represented safely by systemd")
    root_only = "RootDirectoryStartOnly=yes\n" if instance.workspace_uid is None else ""
    return (
        "[Service]\n" + root_only
        + f"BindPaths={raw_path}:/workspace\n"
        + f"BindPaths={instance.workspace_runtime}:/run/profile\n"
    ).encode("ascii")


def _require_profile_cleanup_effective_units(
        instance, mapping: dict, expected_identity: object, *,
        deadline: float | None = None) -> str:
    """Prove systemd resolves only receipt-pinned profile units and drop-ins."""
    identity = _validate_profile_cleanup_identity(expected_identity)
    observed: dict[str, dict[str, str]] = {}
    for role in ("vm", "proxy", "workspace", "metrics"):
        unit = getattr(instance, f"{role}_unit")
        remaining = _stop_deadline_remaining(
            deadline, action=f"profile cleanup effective unit proof ({unit})")
        result = subprocess.run(
            ["/usr/bin/systemctl", "show", "--no-pager",
             "--property=LoadState", "--property=ActiveState", "--property=MainPID",
             "--property=ControlGroup", "--property=FragmentPath",
             "--property=DropInPaths", "--property=NeedDaemonReload", unit],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, timeout=10 if remaining is None else min(10, remaining), check=False)
        _stop_deadline_remaining(
            deadline, action=f"profile cleanup effective unit proof ({unit})")
        if result.returncode:
            raise Refused(f"profile systemd effective unit configuration is unavailable ({unit})")
        values: dict[str, str] = {}
        for line in result.stdout.splitlines():
            key, separator, value = line.partition("=")
            if not separator or key in values:
                raise Refused(f"profile systemd effective unit response is malformed ({unit})")
            values[key] = value
        if set(values) != {
                "LoadState", "ActiveState", "MainPID", "ControlGroup",
                "FragmentPath", "DropInPaths", "NeedDaemonReload"}:
            raise Refused(f"profile systemd effective unit response is incomplete ({unit})")
        observed[role] = values

    # Check protected bytes after systemd's effective snapshot. An in-place
    # edit followed by daemon-reload between an earlier byte proof and this
    # query could otherwise make stale fragment metadata appear trustworthy.
    _verify_profile_cleanup_unit_file_identities(instance, identity, deadline=deadline)
    _verify_workspace_dropin(
        instance, _profile_cleanup_expected_workspace_dropin(instance, mapping),
        deadline=deadline)

    load_states = {values["LoadState"] for values in observed.values()}
    if load_states == {"not-found"}:
        if any(values["ActiveState"] != "inactive" or values["MainPID"] != "0"
               or values["ControlGroup"] or values["FragmentPath"] or values["DropInPaths"]
               for values in observed.values()):
            raise Refused("absent profile unit graph has live or ambiguous effective state")
        return "absent"
    if load_states != {"loaded"}:
        raise Refused("profile systemd unit graph is partial or changing before shutdown")

    for role, values in observed.items():
        unit = getattr(instance, f"{role}_unit")
        expected_dropins = (
            [str(instance.workspace_dropin)]
            if role == "workspace" and _host_assigned_workspace(mapping) else [])
        actual_dropins = values["DropInPaths"].split()
        if (values["LoadState"] != "loaded"
                or values["FragmentPath"] != str(PROFILE_UNIT_DIRECTORY / unit)
                or actual_dropins != expected_dropins
                or values["NeedDaemonReload"] != "no"
                or values["ActiveState"] not in (
                    "inactive", "failed", "active", "activating", "deactivating", "reloading")
                or re.fullmatch(r"(?:0|[1-9][0-9]*)", values["MainPID"]) is None
                or values["ControlGroup"] not in ("", f"/system.slice/{unit}")):
            raise Refused(
                f"profile systemd effective configuration differs from its protected files ({unit})")
    return "loaded"


def _require_profile_cleanup_identity(
        mapping: dict, instance, expected: object, *,
        deadline: float | None = None, catalog_fd: int | None = None) -> None:
    """Bind hosted fixture stop/removal to exact identities while its profile lock is held."""
    identity = _validate_profile_cleanup_identity(expected)
    _stop_deadline_remaining(deadline, action="profile cleanup identity verification")
    _require_profile_cleanup_catalog_identity(
        instance.name, identity, catalog_fd=catalog_fd)
    if (mapping.get("provisioning", {}).get("generation") != identity["generation"]
            or mapping.get("runtime", {}).get("sha") != identity["runtime_sha"]
            or (identity["ports"]["ssh"], identity["ports"]["proxy"],
                identity["ports"]["metrics"])
            != (instance.ssh_port, instance.proxy_port, instance.metrics_port)):
        raise Refused("profile cleanup identity no longer matches its generation or runtime")
    for role in ("vm", "proxy", "workspace", "metrics"):
        unit = getattr(instance, f"{role}_unit")
        row = identity["units"][role]
        if row["name"] != unit:
            raise Refused("profile cleanup identity no longer matches its unit graph")

    disk_fd = os.open(
        instance.disk, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        disk_info = os.fstat(disk_fd)
        disk_path_info = os.stat(instance.disk, follow_symlinks=False)
        if (not stat.S_ISREG(disk_info.st_mode) or disk_info.st_uid != instance.vm_uid
                or disk_info.st_gid != instance.vm_gid
                or stat.S_IMODE(disk_info.st_mode) != 0o600 or disk_info.st_nlink != 1
                or (disk_info.st_dev, disk_info.st_ino)
                != (identity["disk"]["device"], identity["disk"]["inode"])
                or (disk_path_info.st_dev, disk_path_info.st_ino)
                != (disk_info.st_dev, disk_info.st_ino)):
            raise Refused("profile cleanup identity no longer matches its disk")
    finally:
        os.close(disk_fd)

    _verify_profile_cleanup_unit_file_identities(
        instance, identity, deadline=deadline)


def _require_profile_cleanup_journal_identity(
        mapping: dict, instance, expected: object, *,
        catalog_fd: int | None = None) -> None:
    """Retain run identity through the second, final removal lock acquisition."""
    identity = _validate_profile_cleanup_identity(expected)
    _require_profile_cleanup_catalog_identity(
        instance.name, identity, catalog_fd=catalog_fd)
    generation = mapping.get("provisioning")
    transaction = mapping.get("transaction")
    if (mapping.get("name") != instance.name or mapping.get("state") != "removing"
            or not isinstance(transaction, dict)
            or transaction.get("operation") != "remove"
            or not isinstance(generation, dict)
            or generation.get("generation") != identity["generation"]
            or mapping.get("runtime", {}).get("sha") != identity["runtime_sha"]
            or (identity["ports"]["ssh"], identity["ports"]["proxy"],
                identity["ports"]["metrics"])
            != (instance.ssh_port, instance.proxy_port, instance.metrics_port)):
        raise Refused("profile cleanup identity changed before final removal commit")
    artifacts = generation.get("artifacts")
    disk = artifacts.get("disk") if isinstance(artifacts, dict) else None
    if (not isinstance(disk, dict)
            or (disk.get("device"), disk.get("inode"))
            != (identity["disk"]["device"], identity["disk"]["inode"])):
        raise Refused("profile cleanup disk identity changed before final removal commit")
    if transaction.get("cleanup_disk_identity") != identity["disk"]:
        raise Refused("profile cleanup disk receipt is missing from the removal journal")
    units = mapping.get("units")
    if (not isinstance(units, dict)
            or any(units.get(role) != identity["units"][role]["name"]
                   or getattr(instance, f"{role}_unit") != identity["units"][role]["name"]
                   for role in ("vm", "proxy", "workspace", "metrics"))):
        raise Refused("profile cleanup unit graph changed before final removal commit")
    unit_files = transaction.get("unit_files")
    if (not isinstance(unit_files, dict)
            or any(unit_files.get(role) != identity["units"][role]["identity"]
                   for role in ("vm", "proxy", "workspace", "metrics"))):
        raise Refused("profile cleanup unit-file journal changed before final removal commit")


def _require_profile_removal_path_absent(path: pathlib.Path, *, label: str) -> None:
    try:
        os.lstat(path)
    except FileNotFoundError:
        return
    except OSError as error:
        raise Refused(f"profile final removal cannot inspect {label}") from error
    raise Refused(f"profile final removal found residual {label}")


def _finish_profile_removal_without_mapping(
        name: str, caller_uid: int, expected_profile_identity: object) -> None:
    """Resume only the receipt-bound final unlink/rmdir gap under catalog locks."""
    identity = _validate_profile_cleanup_identity(expected_profile_identity)
    policy = _core()._instance_policy()
    if (not isinstance(name, str) or not policy.PROFILE_NAME.fullmatch(name)
            or name in policy.RESERVED_NAMES):
        raise Refused("profile selector is outside the allowed grammar")
    catalog_fd = _take_existing_profile_catalog_lock(
        exclusive=True, operation="receipt-bound final profile removal recovery")
    if catalog_fd is None:
        raise Refused("profile catalog is absent during final removal recovery")
    profile_fd = -1
    directory_fd = -1
    try:
        catalog_root = os.fstat(catalog_fd)
        current_root = os.stat(MAPPING_ROOT, follow_symlinks=False)
        if ((catalog_root.st_dev, catalog_root.st_ino)
                != (current_root.st_dev, current_root.st_ino)):
            raise Refused("profile catalog changed during final removal recovery")
        _require_profile_removal_path_absent(
            MAPPING_ROOT / name / "profile.json", label="mapping")
        try:
            directory_info = os.stat(name, dir_fd=catalog_fd, follow_symlinks=False)
        except FileNotFoundError:
            directory_info = None
        except OSError as error:
            raise Refused("profile catalog entry cannot be inspected for final removal") from error

        if directory_info is not None:
            catalog = identity.get("catalog")
            if (catalog is None or not stat.S_ISDIR(directory_info.st_mode)
                    or directory_info.st_uid != 0 or directory_info.st_gid != 0
                    or stat.S_IMODE(directory_info.st_mode) != 0o700
                    or (directory_info.st_dev, directory_info.st_ino)
                    != (catalog["device"], catalog["inode"])):
                raise Refused("profile final removal catalog identity differs from its receipt")
            profile_fd = _take_existing_profile_operation_lock(name)
            directory_fd = os.open(
                name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=catalog_fd)
            opened = os.fstat(directory_fd)
            current = os.stat(name, dir_fd=catalog_fd, follow_symlinks=False)
            if ((opened.st_dev, opened.st_ino) != (directory_info.st_dev, directory_info.st_ino)
                    or (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino)):
                raise Refused("profile final removal catalog directory changed while opening")

        instance = _instance(name, caller_uid, identity["runtime_sha"])
        units = _profile_unit_names(instance)
        for role in PROFILE_UNIT_ROLES:
            unit = getattr(instance, f"{role}_unit")
            if identity["units"][role]["name"] != unit:
                raise Refused("profile final removal unit graph differs from its receipt")
            _require_profile_removal_path_absent(
                PROFILE_UNIT_DIRECTORY / unit, label=f"unit file {unit}")
            _systemd_unit_absent(unit)
        _check_profile_jobs(units)
        for path, label in (
                (instance.state_root, "private state"),
                (RUNTIME_ROOT / name, "runtime"),
                (instance.workspace_dropin, "workspace drop-in"),
                (instance.workspace_dropin.parent, "workspace unit directory")):
            _require_profile_removal_path_absent(path, label=label)
        _check_profile_jobs(units)
        _assert_profile_ports_unbound(
            instance, expected_ports=tuple(
                identity["ports"][key] for key in ("ssh", "proxy", "metrics")))

        if directory_fd >= 0:
            if os.listdir(directory_fd):
                raise Refused("profile final removal catalog directory is not empty")
            opened = os.fstat(directory_fd)
            current = os.stat(name, dir_fd=catalog_fd, follow_symlinks=False)
            current_root = os.stat(MAPPING_ROOT, follow_symlinks=False)
            if ((opened.st_dev, opened.st_ino)
                    != (identity["catalog"]["device"], identity["catalog"]["inode"])
                    or (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino)
                    or (current_root.st_dev, current_root.st_ino)
                    != (catalog_root.st_dev, catalog_root.st_ino)
                    or os.listdir(directory_fd)):
                raise Refused("profile final removal catalog directory changed before retirement")
            try:
                os.rmdir(name, dir_fd=catalog_fd)
                os.fsync(catalog_fd)
            except OSError as error:
                raise Refused("profile final removal catalog directory could not be retired") \
                    from error
    finally:
        if directory_fd >= 0:
            os.close(directory_fd)
        if profile_fd >= 0:
            os.close(profile_fd)
        os.close(catalog_fd)


def _remove_profile(name: str, caller_uid: int, *,
                    expected_profile_identity: dict | None = None) -> None:
    core = _core()
    if expected_profile_identity is not None:
        try:
            os.lstat(MAPPING_ROOT / name / "profile.json")
        except FileNotFoundError:
            _finish_profile_removal_without_mapping(
                name, caller_uid, expected_profile_identity)
            print(f"Removed named VM profile {name}; workspace, installed runtimes, "
                  "and shared base were retained.")
            return
    lock_fd = _take_existing_profile_operation_lock(name)
    try:
        try:
            mapping, instance = core.load_mapping(
                name, expected_owner_uid=caller_uid, require_ready=False)
        except (core.Refused, OSError) as error:
            mapping_path = MAPPING_ROOT / name / "profile.json"
            try:
                os.lstat(mapping_path)
            except FileNotFoundError:
                if expected_profile_identity is not None:
                    os.close(lock_fd)
                    lock_fd = -1
                    _finish_profile_removal_without_mapping(
                        name, caller_uid, expected_profile_identity)
                    print(f"Removed named VM profile {name}; workspace, installed runtimes, "
                          "and shared base were retained.")
                    return
            raise Refused("profile metadata is unavailable or invalid") from error
        if expected_profile_identity is None:
            mapping = _remove_profile_transaction(core, mapping, instance, caller_uid)
        else:
            if mapping.get("state") == "removing":
                _require_profile_cleanup_journal_identity(
                    mapping, instance, expected_profile_identity)
            else:
                _require_profile_cleanup_identity(mapping, instance, expected_profile_identity)
            mapping = _remove_profile_transaction(
                core, mapping, instance, caller_uid,
                expected_profile_identity=expected_profile_identity)
    finally:
        if lock_fd >= 0:
            os.close(lock_fd)

    if expected_profile_identity is None:
        _commit_profile_removal(core, mapping, instance, caller_uid)
    else:
        _commit_profile_removal(
            core, mapping, instance, caller_uid,
            expected_profile_identity=expected_profile_identity)
    print(f"Removed named VM profile {name}; workspace, installed runtimes, and shared base were retained.")


def _remove_profile_transaction(core, mapping: dict, instance,
                                caller_uid: int, *,
                                expected_profile_identity: dict | None = None) -> dict:
    _verify_removal_mount_boundaries(mapping, instance)
    empty_install = _is_empty_fresh_install(mapping)
    if mapping["state"] in ("ready", "unprovisioned") or empty_install:
        if not empty_install:
            _require_profile_units_stopped(instance)
        _verify_profile_accounts(mapping, allow_blank_marker=True)
        if empty_install:
            _verify_empty_fresh_install_layout(mapping, instance)
            unit_files = _capture_profile_unit_files(
                mapping, instance, empty_install=True)
            for role in PROFILE_UNIT_ROLES:
                _systemd_unit_absent(getattr(instance, f"{role}_unit"))
            _check_profile_jobs(_profile_unit_names(instance))
            _assert_profile_ports_unbound(instance)
        else:
            unit_files = _capture_profile_unit_files(
                mapping, instance, empty_install=False)
            if expected_profile_identity is not None:
                identity = _validate_profile_cleanup_identity(expected_profile_identity)
                if any(unit_files.get(role) != identity["units"][role]["identity"]
                       for role in ("vm", "proxy", "workspace", "metrics")):
                    raise Refused("profile cleanup unit identities differ before removal journaling")
        if mapping["state"] == "ready":
            specs = _profile_provisioning_specs(mapping, instance)
            if expected_profile_identity is not None:
                identity = _validate_profile_cleanup_identity(expected_profile_identity)
                disk_spec = next((spec for spec in specs if spec["key"] == "disk"), None)
                if disk_spec is None:
                    raise Refused("profile cleanup identity has no provisioned disk to bind")
                disk_spec["record"] = dict(disk_spec["record"])
                disk_spec["record"]["device"] = identity["disk"]["device"]
                disk_spec["record"]["inode"] = identity["disk"]["inode"]
                disk_spec["require_record_identity"] = True
            for spec in specs:
                _verify_reset_artifact(
                    spec["path"], {**spec, "base_path": instance.base_path}, core)
            _verify_reset_layout(mapping, instance)
        elif mapping["state"] == "unprovisioned":
            _verify_reprovision_layout(mapping, instance, None)
        _confirm_profile_remove(mapping["name"])
        current_generation = (None if mapping["provisioning"] is None
                              else mapping["provisioning"]["generation"])
        updated = json.loads(json.dumps(mapping))
        updated["state"] = "removing"
        updated["transaction"] = {
            "schema_version": 2, "operation": "remove",
            "transaction_id": str(uuid.uuid4()),
            "phase": "units-reloading" if empty_install else "prepared",
            "generation": current_generation,
            "source_state": "empty-install" if empty_install else mapping["state"],
            "unit_files": unit_files,
        }
        if expected_profile_identity is not None:
            identity = _validate_profile_cleanup_identity(expected_profile_identity)
            provisioning = updated.get("provisioning")
            artifacts = provisioning.get("artifacts") if isinstance(provisioning, dict) else None
            disk_record = artifacts.get("disk") if isinstance(artifacts, dict) else None
            if not isinstance(disk_record, dict):
                raise Refused("profile cleanup identity has no provisioned disk to bind")
            if ("device" in disk_record
                    and (disk_record.get("device"), disk_record.get("inode"))
                    != (identity["disk"]["device"], identity["disk"]["inode"])):
                raise Refused("profile cleanup disk identity differs before removal journaling")
            disk_record["device"] = identity["disk"]["device"]
            disk_record["inode"] = identity["disk"]["inode"]
            updated["transaction"]["cleanup_disk_identity"] = dict(identity["disk"])
        mapping = _profile_mapping_update(core, updated)
    elif mapping["state"] == "removing":
        if expected_profile_identity is not None:
            _require_profile_cleanup_journal_identity(
                mapping, instance, expected_profile_identity)
        _confirm_profile_remove(mapping["name"])
    else:
        raise Refused("profile removal cannot start during another lifecycle transaction; "
                      "partial install evidence is retained")
    if mapping["transaction"]["operation"] != "remove":
        raise Refused("profile removal found a foreign lifecycle journal")
    return _remove_profile_components(
        core, mapping, instance, expected_profile_identity=expected_profile_identity)


def _is_empty_fresh_install(mapping: dict) -> bool:
    transaction = mapping.get("transaction")
    return (
        mapping.get("state") == "installing"
        and mapping.get("provisioning") is None
        and isinstance(transaction, dict)
        and transaction.get("operation") == "install"
        and transaction.get("mode") == "fresh"
        and transaction.get("phase") == "preparing"
    )


def _verify_removal_mount_boundaries(mapping: dict, instance) -> None:
    _require_same_mount(MAPPING_ROOT / instance.name, MAPPING_ROOT,
                        label=f"catalog/{instance.name}")
    unit_root = pathlib.Path("/etc/systemd/system")
    for role in PROFILE_UNIT_ROLES:
        _require_same_mount(unit_root / getattr(instance, f"{role}_unit"), unit_root,
                            label=f"unit/{role}")
    dropin = instance.workspace_dropin
    _require_same_mount(dropin.parent, unit_root, label="workspace-unit-directory")
    _require_same_mount(dropin, dropin.parent, label="workspace-drop-in")

    if instance.state_root.exists() or instance.state_root.is_symlink():
        _require_same_mount(instance.state_root, STATE_ROOT, label=f"state/{instance.name}")
        for directory in (instance.vm_state, instance.client_state):
            if directory.exists() or directory.is_symlink():
                _require_same_mount(directory, instance.state_root,
                                    label=f"state/{instance.name}/{directory.name}")
    runtime = RUNTIME_ROOT / instance.name
    if runtime.exists() or runtime.is_symlink():
        _require_same_mount(runtime, RUNTIME_ROOT, label=f"runtime/{instance.name}")
        for directory in (instance.qmp_runtime, instance.proxy_runtime,
                          instance.workspace_runtime, _profile_readiness_runtime(instance)):
            if directory.exists() or directory.is_symlink():
                _require_same_mount(directory, runtime,
                                    label=f"runtime/{instance.name}/{directory.name}")
        for path in (instance.qmp_socket, instance.metrics_socket, instance.proxy_port_file,
                     instance.workspace_socket,
                     pathlib.Path(str(instance.workspace_socket) + ".pid"),
                     _profile_readiness_runtime(instance) / "identity",
                     _profile_readiness_runtime(instance) / "known_hosts"):
            if path.exists() or path.is_symlink():
                _require_same_mount(path, path.parent, label=f"runtime/{path.name}")


def _verify_empty_fresh_install_layout(mapping: dict, instance) -> None:
    if not _is_empty_fresh_install(mapping):
        raise Refused("incomplete profile install has no safely removable empty-state journal")
    _safe_root_dir(instance.state_root, mode=0o711)
    vm_user = pwd.getpwuid(instance.vm_uid)
    owner = pwd.getpwuid(mapping["owner_uid"])
    _safe_root_dir(instance.vm_state, uid=vm_user.pw_uid, gid=instance.vm_gid, mode=0o700)
    _safe_root_dir(instance.client_state, uid=owner.pw_uid, gid=owner.pw_gid, mode=0o700)
    _require_same_mount(instance.state_root, STATE_ROOT, label=instance.name)
    _require_same_mount(instance.vm_state, instance.state_root, label=f"{instance.name}/vm")
    _require_same_mount(instance.client_state, instance.state_root,
                        label=f"{instance.name}/client")
    if (set(os.listdir(instance.state_root)) != {"vm", "client"}
            or os.listdir(instance.vm_state) or os.listdir(instance.client_state)):
        raise Refused("partial profile installation contains unjournaled state; preserving evidence")
    runtime = RUNTIME_ROOT / instance.name
    if runtime.exists() or runtime.is_symlink():
        raise Refused("partial profile installation contains unjournaled runtime state")
    for role in PROFILE_UNIT_ROLES:
        unit_path = pathlib.Path("/etc/systemd/system") / getattr(instance, f"{role}_unit")
        if unit_path.exists() or unit_path.is_symlink():
            raise Refused("partial profile installation contains an unjournaled unit file")
    dropin = instance.workspace_dropin
    if dropin.exists() or dropin.is_symlink() or dropin.parent.exists() or dropin.parent.is_symlink():
        raise Refused("partial profile installation contains unjournaled workspace configuration")


def _commit_profile_removal(core, mapping: dict, instance, caller_uid: int, *,
                            expected_profile_identity: dict | None = None) -> None:
    name = mapping["name"]
    catalog_fd = _take_profile_catalog_lock(exclusive=True, operation="profile removal commit")
    try:
        lock_fd = _take_profile_operation_lock(name)
        try:
            try:
                current, _instance = core.load_mapping(
                    name, expected_owner_uid=caller_uid, require_ready=False)
            except (core.Refused, OSError) as error:
                raise Refused("profile mapping is unavailable at removal commit") from error
            if (current["state"] != "removing"
                    or current["transaction"]["operation"] != "remove"
                    or current["transaction"]["phase"] != "accounts-removed"
                    or current["transaction"]["transaction_id"]
                    != mapping["transaction"]["transaction_id"]):
                raise Refused("profile removal journal changed before final mapping unlink")
            if expected_profile_identity is not None:
                _require_profile_cleanup_journal_identity(
                    current, instance, expected_profile_identity, catalog_fd=catalog_fd)
            _remove_account_absent(current)
            _remove_profile_final_units_absent(instance, current)
            for path in (instance.state_root, RUNTIME_ROOT / instance.name):
                if path.exists() or path.is_symlink():
                    raise Refused("profile private state remains before final mapping unlink")
            _require_same_mount(MAPPING_ROOT / name, MAPPING_ROOT, label=f"catalog/{name}")
            locked_directory = os.fstat(lock_fd)
            if expected_profile_identity is not None:
                catalog_identity = _validate_profile_cleanup_identity(
                    expected_profile_identity).get("catalog")
                if (catalog_identity is not None
                        and (locked_directory.st_dev, locked_directory.st_ino)
                        != (catalog_identity["device"], catalog_identity["inode"])):
                    raise Refused("profile catalog identity changed before final removal")
            catalog_entry = os.stat(name, dir_fd=catalog_fd, follow_symlinks=False)
            if ((locked_directory.st_dev, locked_directory.st_ino)
                    != (catalog_entry.st_dev, catalog_entry.st_ino)
                    or not stat.S_ISDIR(catalog_entry.st_mode)
                    or catalog_entry.st_uid != 0 or catalog_entry.st_gid != 0
                    or stat.S_IMODE(catalog_entry.st_mode) != 0o700):
                raise Refused("profile catalog directory changed before final removal")
            directory_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY
                                   | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=catalog_fd)
            try:
                opened_directory = os.fstat(directory_fd)
                if ((opened_directory.st_dev, opened_directory.st_ino)
                        != (locked_directory.st_dev, locked_directory.st_ino)):
                    raise Refused("profile catalog directory changed while opening final removal")
                entries = set(os.listdir(directory_fd))
                if entries != {"profile.json"}:
                    raise Refused("profile catalog directory contains unknown removal state")
                info = os.stat("profile.json", dir_fd=directory_fd, follow_symlinks=False)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                        or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                    raise Refused("profile mapping identity is unsafe at final removal")
                payload = os.open("profile.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                  dir_fd=directory_fd)
                try:
                    opened = os.fstat(payload)
                    if ((opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)
                            or not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1
                            or opened.st_uid != 0 or opened.st_gid != 0
                            or stat.S_IMODE(opened.st_mode) != 0o600):
                        raise Refused("profile mapping changed while opening final removal commit")
                    mapping_bytes = b""
                    while block := os.read(payload, 65536):
                        mapping_bytes += block
                        if len(mapping_bytes) > core.MAX_MAPPING_BYTES:
                            raise Refused("profile mapping exceeds its fixed bound at removal")
                finally:
                    os.close(payload)
                try:
                    decoded = json.loads(mapping_bytes, object_pairs_hook=_reject_duplicate_pairs)
                except (UnicodeError, json.JSONDecodeError) as error:
                    raise Refused("profile mapping is malformed at final removal commit") from error
                if decoded != current:
                    raise Refused("profile mapping changed before final removal commit")
                os.unlink("profile.json", dir_fd=directory_fd)
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
            try:
                os.rmdir(name, dir_fd=catalog_fd)
                os.fsync(catalog_fd)
            except OSError as error:
                raise Refused("profile mapping directory could not be retired") from error
        finally:
            os.close(lock_fd)
    finally:
        os.close(catalog_fd)


def _assert_profile_unit_files_absent(instance, mapping: dict) -> None:
    for role in PROFILE_UNIT_ROLES:
        unit = getattr(instance, f"{role}_unit")
        path = pathlib.Path("/etc/systemd/system") / unit
        if path.exists() or path.is_symlink():
            raise Refused(f"profile unit file remains before final mapping unlink: {unit}")
    dropin = instance.workspace_dropin
    if dropin.exists() or dropin.is_symlink():
        raise Refused("profile workspace drop-in remains before final mapping unlink")
    if dropin.parent.exists() or dropin.parent.is_symlink():
        if not _host_assigned_workspace(mapping):
            raise Refused("profile without a host workspace has an unexpected workspace unit directory")
        _require_same_mount(dropin.parent, dropin.parent.parent,
                            label=dropin.parent.name)
        _safe_root_dir(dropin.parent, mode=0o755)
        if os.listdir(dropin.parent):
            raise Refused("profile workspace unit directory has remaining files")
        os.rmdir(dropin.parent)
        _fsync_directory(dropin.parent.parent)


def _remove_profile_final_units_absent(instance, mapping: dict) -> None:
    _assert_profile_unit_files_absent(instance, mapping)
    for role in PROFILE_UNIT_ROLES:
        unit = getattr(instance, f"{role}_unit")
        _systemd_unit_absent(unit)
    _check_profile_jobs(_profile_unit_names(instance))


def _reprovision_stage_path(stage: pathlib.Path, spec: dict) -> pathlib.Path:
    group = "vm" if spec["key"] in ("disk", "seed", "host-private", "host-public") else "client"
    return stage / group / spec["path"].name


def _write_profile_bytes(path: pathlib.Path, payload: bytes, *, uid: int,
                          gid: int, mode: int) -> None:
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                     | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    except OSError as error:
        raise Refused(f"preserving pre-existing reprovision artifact: {path.name}") from error
    try:
        view = memoryview(payload)
        while view:
            count = os.write(fd, view)
            if count <= 0:
                raise Refused("profile artifact write made no progress")
            view = view[count:]
        os.fchown(fd, uid, gid)
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)
    _fsync_directory(path.parent)


def _fsync_profile_file(path: pathlib.Path) -> None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise Refused("reprovision artifact cannot be durably reopened") from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise Refused("reprovision artifact type/link count is unsafe before journaling")
        os.fsync(fd)
    finally:
        os.close(fd)


def _verify_reprovision_layout(mapping: dict, instance, stage: pathlib.Path | None) -> None:
    vm_user = pwd.getpwuid(instance.vm_uid)
    owner = pwd.getpwuid(mapping["owner_uid"])
    _safe_root_dir(instance.state_root, mode=0o711)
    _safe_root_dir(instance.vm_state, uid=vm_user.pw_uid, gid=instance.vm_gid, mode=0o700)
    _safe_root_dir(instance.client_state, uid=owner.pw_uid, gid=owner.pw_gid, mode=0o700)
    try:
        root_entries = set(os.listdir(instance.state_root))
        vm_entries = set(os.listdir(instance.vm_state))
        client_entries = set(os.listdir(instance.client_state))
    except OSError as error:
        raise Refused("profile reprovision state cannot be safely enumerated") from error
    if mapping["state"] == "unprovisioned":
        if root_entries != {"vm", "client"} or vm_entries or client_entries:
            raise Refused("unprovisioned profile contains stale or unknown persistent artifacts")
        return
    if mapping["state"] != "installing" or stage is None:
        raise Refused("profile reprovision layout has no active install journal")
    stage_name = stage.name
    phase = mapping["transaction"]["phase"]
    allowed_root = {"vm", "client"}
    if stage.exists() or stage.is_symlink():
        allowed_root.add(stage_name)
        _safe_root_dir(stage, mode=0o700)
        try:
            stage_entries = set(os.listdir(stage))
        except OSError as error:
            raise Refused("profile reprovision stage cannot be inspected") from error
        if stage_entries != {"vm", "client"}:
            raise Refused("profile reprovision stage has an unexpected layout")
        _safe_root_dir(stage / "vm", uid=vm_user.pw_uid, gid=instance.vm_gid, mode=0o700)
        _safe_root_dir(stage / "client", uid=owner.pw_uid, gid=owner.pw_gid, mode=0o700)
    elif phase != "published":
        raise Refused("profile reprovision stage disappeared before publication completed")
    if root_entries != allowed_root:
        raise Refused("profile state root contains unknown reprovision objects")
    expected_vm = {instance.disk.name, instance.seed.name, instance.host_key.name,
                   pathlib.Path(str(instance.host_key) + ".pub").name}
    expected_client = {instance.control_key.name,
                       pathlib.Path(str(instance.control_key) + ".pub").name,
                       instance.known_hosts.name}
    if not vm_entries <= expected_vm or not client_entries <= expected_client:
        raise Refused("profile reprovision found unknown live artifact names")
    if stage.exists() or stage.is_symlink():
        try:
            staged_vm = set(os.listdir(stage / "vm"))
            staged_client = set(os.listdir(stage / "client"))
        except OSError as error:
            raise Refused("profile reprovision staging directories cannot be enumerated") from error
        if not staged_vm <= expected_vm or not staged_client <= expected_client:
            raise Refused("profile reprovision stage contains unknown artifact names")
    if mapping["provisioning"] is None:
        if phase != "prepared" or vm_entries or client_entries:
            raise Refused("incomplete reprovision has unjournaled artifacts")
        if stage.exists() and any(os.listdir(stage / section) for section in ("vm", "client")):
            raise Refused("incomplete reprovision stage contains unjournaled artifacts")


def _start_profile_reprovision(core, mapping: dict, instance, provision) -> None:
    if mapping["state"] != "unprovisioned" or mapping["provisioning"] is not None:
        raise Refused("only an unprovisioned profile can begin reprovisioning")
    if mapping["runtime"]["sha"] != instance.runtime_sha:
        raise Refused("reprovision cannot change the profile's pinned runtime SHA")
    _require_profile_units_stopped(instance)
    _verify_profile_accounts(mapping)
    for role in PROFILE_UNIT_ROLES:
        unit = getattr(instance, f"{role}_unit")
        _verify_unit_bytes(unit, _expected_unit_text(instance, role=role))
    _verify_profile_workspace_configuration(instance, mapping)
    _verify_reprovision_layout(mapping, instance, None)
    base_info = _ensure_base(instance, provision)
    if (base_info.get("sha256") != provision.IMAGE_SHA256
            or base_info.get("virtual_size") != provision.PROFILE_BASE_VIRTUAL_SIZE):
        raise Refused("approved profile base does not match the fixed v2 image contract")
    updated = json.loads(json.dumps(mapping))
    generation = str(uuid.uuid4())
    updated["state"] = "installing"
    updated["transaction"] = {
        "schema_version": 2, "operation": "install", "transaction_id": str(uuid.uuid4()),
        "phase": "prepared", "mode": "reprovision", "generation": generation,
    }
    _reset_profile_mapping_update(core, updated)
    _resume_profile_reprovision(updated, instance, provision, core=core)


def _resume_profile_reprovision(mapping: dict, instance, provision, *, core=None) -> None:
    core = _core() if core is None else core
    transaction = mapping["transaction"]
    if (mapping["state"] != "installing" or transaction["operation"] != "install"
            or transaction["mode"] != "reprovision"):
        raise Refused("profile does not contain an explicit reprovision transaction")
    _verify_profile_accounts(mapping)
    transaction_id = transaction["transaction_id"]
    stage = instance.state_root / f".reprovision-{transaction_id}"
    _verify_reprovision_layout(mapping, instance, stage)
    if mapping["provisioning"] is None:
        if transaction["phase"] != "prepared":
            raise Refused("reprovision journal phase has no staged artifact identities")
        if stage.exists() or stage.is_symlink():
            raise Refused("preserving incomplete reprovision stage without artifact identities")
        _build_profile_reprovision_stage(core, mapping, instance, stage, provision)
        return

    specs = _profile_provisioning_specs(mapping, instance)
    keys = tuple(spec["key"] for spec in specs)
    phase = transaction["phase"]
    valid_phases = {"staged", "published"} | {
        f"{prefix}-{key}" for prefix in ("moving", "moved") for key in keys}
    if phase not in valid_phases:
        raise Refused("reprovision journal phase is unsupported")
    if phase != "published":
        for spec in specs:
            source = spec["path"]
            staged = _reprovision_stage_path(stage, spec)
            source_exists = source.exists() or source.is_symlink()
            staged_exists = staged.exists() or staged.is_symlink()
            if source_exists == staged_exists:
                raise Refused("reprovision found a missing or duplicate authorized artifact")
            candidate = source if source_exists else staged
            _verify_reset_artifact(
                candidate, {**spec, "base_path": instance.base_path}, core)
            if staged_exists:
                mapping = _reset_profile_mapping_update(
                    core, _reset_phase(mapping, f"moving-{spec['key']}"))
                stage_fd = os.open(staged.parent, os.O_RDONLY | os.O_DIRECTORY
                                    | os.O_NOFOLLOW | os.O_CLOEXEC)
                source_fd = os.open(source.parent, os.O_RDONLY | os.O_DIRECTORY
                                   | os.O_NOFOLLOW | os.O_CLOEXEC)
                try:
                    _rename_noreplace(stage_fd, staged.name, source_fd, source.name)
                    os.fsync(source_fd)
                    os.fsync(stage_fd)
                    _verify_reset_artifact(
                        source, {**spec, "base_path": instance.base_path}, core)
                finally:
                    os.close(source_fd)
                    os.close(stage_fd)
            mapping = _reset_profile_mapping_update(
                core, _reset_phase(mapping, f"moved-{spec['key']}"))
        mapping = _reset_profile_mapping_update(core, _reset_phase(mapping, "published"))
    for spec in specs:
        _verify_reset_artifact(
            spec["path"], {**spec, "base_path": instance.base_path}, core)
    _verify_reprovision_layout(mapping, instance, stage)
    if stage.exists():
        for section in ("vm", "client"):
            path = stage / section
            if os.listdir(path):
                raise Refused("reprovision stage retained files after publication")
            os.rmdir(path)
        os.rmdir(stage)
        _fsync_directory(instance.state_root)
    updated = json.loads(json.dumps(mapping))
    updated["state"] = "ready"
    updated["transaction"] = None
    _reset_profile_mapping_update(core, updated)
    print(f"Reprovisioned named profile {mapping['name']} at its retained runtime SHA.")


def _build_profile_reprovision_stage(core, mapping: dict, instance,
                                     stage: pathlib.Path, provision) -> None:
    transaction = mapping["transaction"]
    vm_user = pwd.getpwuid(instance.vm_uid)
    owner = pwd.getpwuid(mapping["owner_uid"])
    _mkdir(stage, mode=0o700)
    _fsync_directory(instance.state_root)
    _mkdir(stage / "vm", uid=vm_user.pw_uid, gid=instance.vm_gid, mode=0o700)
    _mkdir(stage / "client", uid=owner.pw_uid, gid=owner.pw_gid, mode=0o700)
    _fsync_directory(stage)
    staged_instance = dataclasses.replace(
        instance, vm_state=stage / "vm", client_state=stage / "client",
        disk=stage / "vm" / instance.disk.name, seed=stage / "vm" / instance.seed.name,
        host_key=stage / "vm" / instance.host_key.name,
        control_key=stage / "client" / instance.control_key.name,
        known_hosts=stage / "client" / instance.known_hosts.name)
    _generate_key(staged_instance.host_key, uid=vm_user.pw_uid, gid=instance.vm_gid,
                  label=f"little-mester-profile-{instance.name}-host")
    _generate_key(staged_instance.control_key, uid=owner.pw_uid, gid=owner.pw_gid,
                  label=f"little-mester-profile-{instance.name}-control")
    _seed_profile(
        staged_instance, owner_uid=mapping["owner_uid"],
        workspace_mode=getattr(instance, "workspace_mode", "host-assigned"))
    host_public = pathlib.Path(str(staged_instance.host_key) + ".pub").read_text(
        encoding="ascii").strip()
    _write_profile_bytes(
        staged_instance.known_hosts,
        f"[127.0.0.1]:{instance.ssh_port} {host_public}\n".encode("ascii"),
        uid=owner.pw_uid, gid=owner.pw_gid, mode=0o600)
    directory_fd = os.open(staged_instance.vm_state,
                           os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        disk_info = provision.create_profile_overlay(
            base_path=str(instance.base_path), base_sha256=provision.IMAGE_SHA256,
            base_virtual_size=provision.PROFILE_BASE_VIRTUAL_SIZE,
            directory_fd=directory_fd, directory_uid=vm_user.pw_uid,
            directory_gid=instance.vm_gid)
    finally:
        os.close(directory_fd)
    for path in (
            staged_instance.disk, staged_instance.seed, staged_instance.host_key,
            pathlib.Path(str(staged_instance.host_key) + ".pub"),
            staged_instance.control_key,
            pathlib.Path(str(staged_instance.control_key) + ".pub"),
            staged_instance.known_hosts):
        _fsync_profile_file(path)
    _fsync_directory(staged_instance.vm_state)
    _fsync_directory(staged_instance.client_state)
    _fsync_directory(stage)
    artifacts = {
        "disk": {key: disk_info[key] for key in ("virtual_size", "allocated_bytes")},
        "seed": _file_record(staged_instance.seed, uid=vm_user.pw_uid,
                             gid=instance.vm_gid, mode=0o600, digest=True),
        "host_private": _file_record(staged_instance.host_key, uid=vm_user.pw_uid,
                                     gid=instance.vm_gid, mode=0o600, digest=False),
        "host_public": _file_record(
            pathlib.Path(str(staged_instance.host_key) + ".pub"), uid=vm_user.pw_uid,
            gid=instance.vm_gid, mode=0o644, digest=True),
        "client_private": _file_record(staged_instance.control_key, uid=owner.pw_uid,
                                       gid=owner.pw_gid, mode=0o600, digest=False),
        "client_public": _file_record(
            pathlib.Path(str(staged_instance.control_key) + ".pub"), uid=owner.pw_uid,
            gid=owner.pw_gid, mode=0o644, digest=True),
        "known_hosts": _file_record(staged_instance.known_hosts, uid=owner.pw_uid,
                                    gid=owner.pw_gid, mode=0o600, digest=True),
    }
    updated = json.loads(json.dumps(mapping))
    updated["transaction"]["phase"] = "staged"
    updated["provisioning"] = {
        "generation": transaction["generation"], "artifacts": artifacts}
    _reset_profile_mapping_update(core, updated)
    _resume_profile_reprovision(updated, instance, provision, core=core)


def _cleanup_proxy_port_file(instance, *, deadline: float | None = None) -> None:
    _stop_deadline_remaining(deadline, action="profile proxy artifact cleanup")
    path = instance.proxy_port_file
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    proxy_uid = pwd.getpwnam(instance.proxy_user).pw_uid
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != proxy_uid or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1 or info.st_size > 16):
        raise Refused("preserving changed profile proxy port-file evidence")
    _stop_deadline_remaining(deadline, action="profile proxy port-file read")
    if _read_bounded(path, uid=proxy_uid, mode=0o600, limit=16) != f"{instance.proxy_port}\n".encode():
        raise Refused("preserving mismatched profile proxy port-file evidence")
    _stop_deadline_remaining(deadline, action="profile proxy port-file retirement")
    os.unlink(path)


def _profile_public_record(core, mapping: dict, caller_uid: int) -> dict:
    """Return only stable owner-facing identity, lifecycle, and revision fields."""
    if mapping.get("owner_uid") != caller_uid:
        raise Refused("profile catalog contains metadata for a different owner")
    try:
        instance = core.instance_from_mapping(
            mapping, expected_owner_uid=caller_uid, require_ready=False)
    except core.Refused as error:
        raise Refused("profile catalog contains invalid protected metadata") from error
    record = {
        "name": mapping["name"],
        "state": mapping["state"],
        "runtime_sha": mapping["runtime"]["sha"],
        "workspace": ("guest-local" if _guest_local_workspace(mapping)
                      else "assigned" if _host_assigned_workspace(mapping)
                      else "unassigned"),
        "services": None,
    }
    if mapping["state"] in ("ready", "unprovisioned"):
        record["services"] = {
            "vm": _systemd_state(instance.vm_unit),
            "proxy": _systemd_state(instance.proxy_unit),
            "workspace": _systemd_state(instance.workspace_unit),
            "metrics": _systemd_state(instance.metrics_unit),
        }
    return record


def _same_instance_descriptor(left, right) -> bool:
    """Compare every derived instance field across fresh fixed-module loads.

    The signed core currently reconstructs the dataclass module on each load.
    Dataclass equality requires identical class objects, so equivalent
    descriptors from two loads otherwise compare unequal despite identical
    validated mapping and fields. Only accept the same fixed descriptor type
    and compare its complete declared field set and values.
    """
    if left is right:
        return True
    if (not dataclasses.is_dataclass(left) or isinstance(left, type)
            or not dataclasses.is_dataclass(right) or isinstance(right, type)):
        return False
    left_type, right_type = type(left), type(right)
    if ((left_type.__module__, left_type.__qualname__)
            != (right_type.__module__, right_type.__qualname__)):
        return False
    left_fields = dataclasses.fields(left)
    right_fields = dataclasses.fields(right)
    if tuple(field.name for field in left_fields) != tuple(
            field.name for field in right_fields):
        return False
    return all(getattr(left, field.name) == getattr(right, field.name)
               for field in left_fields)


def _stopped_profile_runtime_directory_absent(instance, path: pathlib.Path) -> bool:
    """Prove one fixed volatile artifact directory is absent, without creating it."""
    root = RUNTIME_ROOT
    profile_root = root / instance.name
    path = pathlib.Path(path)
    fixed_runtime_dirs = {
        pathlib.Path(instance.qmp_runtime),
        pathlib.Path(instance.proxy_runtime),
        pathlib.Path(instance.workspace_runtime),
    }
    if path not in fixed_runtime_dirs or path.parent != profile_root:
        raise Refused("profile runtime artifact directory differs from its fixed path")

    parent = root.parent
    while True:
        try:
            parent_info = os.lstat(parent)
        except OSError as error:
            raise Refused("profile runtime path ancestry is unavailable") from error
        if not stat.S_ISDIR(parent_info.st_mode) or stat.S_ISLNK(parent_info.st_mode):
            raise Refused("profile runtime path ancestry is unsafe")
        if parent == parent.parent:
            break
        parent = parent.parent

    for directory, mode in ((root, 0o755), (profile_root, 0o711)):
        try:
            info = os.lstat(directory)
        except FileNotFoundError:
            return True
        except OSError as error:
            raise Refused("profile runtime directory cannot be inspected") from error
        if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != mode):
            raise Refused("profile runtime directory has unsafe metadata")

    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return True
    except OSError as error:
        raise Refused("profile runtime artifact directory cannot be inspected") from error
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise Refused("profile runtime artifact path is not a safe directory")

    try:
        if path == instance.qmp_runtime:
            user = pwd.getpwnam(instance.vm_user)
            identities = {(user.pw_uid, user.pw_gid, 0o700)}
        elif path == instance.proxy_runtime:
            user = pwd.getpwnam(instance.proxy_user)
            identities = {(user.pw_uid, user.pw_gid, 0o700)}
        else:
            owner = pwd.getpwuid(instance.owner_uid)
            control_gid = grp.getgrnam("lm-vm-control").gr_gid
            identities = {(0, control_gid, 0o750),
                          (owner.pw_uid, instance.vm_gid, 0o2710)}
    except (KeyError, OSError) as error:
        raise Refused("profile runtime directory identity is unavailable") from error
    identity = (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))
    if identity not in identities:
        raise Refused("profile runtime artifact directory has unsafe metadata")
    return False


def _cleanup_stopped_profile_artifacts(
        instance, *, allow_missing_runtime: bool = False,
        deadline: float | None = None) -> None:
    """Remove guarded artifacts after stop, optionally accepting reboot-time absence."""
    deadline_args = {"deadline": deadline} if deadline is not None else {}
    if not allow_missing_runtime:
        _stop_deadline_remaining(deadline, action="profile artifact cleanup")
        _cleanup_proxy_port_file(instance, **deadline_args)
        _stop_deadline_remaining(deadline, action="profile artifact cleanup")
        _cleanup_workspace_socket(instance, **deadline_args)
        _stop_deadline_remaining(deadline, action="profile artifact cleanup")
        _cleanup_qmp_socket(instance, **deadline_args)
        _stop_deadline_remaining(deadline, action="profile artifact cleanup")
        _cleanup_metrics_socket(instance, **deadline_args)
        _stop_deadline_remaining(deadline, action="profile artifact cleanup")
        return
    _stop_deadline_remaining(deadline, action="profile artifact cleanup")
    if not _stopped_profile_runtime_directory_absent(instance, instance.proxy_runtime):
        _cleanup_proxy_port_file(instance, **deadline_args)
    _stop_deadline_remaining(deadline, action="profile artifact cleanup")
    if (instance.workspace_path is not None
            and not _stopped_profile_runtime_directory_absent(
                instance, instance.workspace_runtime)):
        _cleanup_workspace_socket(instance, **deadline_args)
    _stop_deadline_remaining(deadline, action="profile artifact cleanup")
    if not _stopped_profile_runtime_directory_absent(instance, instance.qmp_runtime):
        _cleanup_qmp_socket(instance, **deadline_args)
        _cleanup_metrics_socket(instance, **deadline_args)
    _stop_deadline_remaining(deadline, action="profile artifact cleanup")


def _rollback_failed_profile_start(instance, mapping: dict, startup_error: BaseException,
                                   *, require_definitive_vm_failure: bool = False,
                                   startup_cause: BaseException | None = None) -> None:
    """Stop a failed start only after admission is released and VM state is safe."""
    if startup_cause is not None:
        startup_error.__cause__ = startup_cause
    try:
        vm_state = _systemd_state(instance.vm_unit)
        vm_pending = _unit_has_pending_job(instance.vm_unit)
    except Exception as error:
        raise Refused(
            f"{startup_error}; profile startup rollback failed because VM state and "
            f"pending-job status could not be verified; stop and artifact cleanup "
            f"were not attempted: {error}") from startup_error
    if vm_state in ("active", "activating") and vm_pending:
        raise Refused(
            f"{startup_error}; profile startup rollback was not attempted because "
            f"the VM is {vm_state} with a pending systemd job") from startup_error
    if (require_definitive_vm_failure
            and (vm_state not in ("inactive", "failed") or vm_pending)):
        raise Refused(
            f"{startup_error}; profile startup rollback was not attempted because "
            f"timeout status is not definitive (VM state={vm_state}, pending={vm_pending})") \
            from startup_error

    try:
        stop_result = _stop_profile_systemd_units(instance)
        if stop_result.returncode:
            raise Refused("fixed profile stop graph returned a nonzero status")
        _stop_deadline_remaining(
            stop_result.deadline, action="profile rollback before artifact cleanup")
        cleanup_kwargs = ({"deadline": stop_result.deadline}
                          if stop_result.deadline is not None else {})
        _cleanup_stopped_profile_artifacts(instance, **cleanup_kwargs)
        _remove_readiness_credentials(
            _profile_readiness_runtime(instance), expected_uid=mapping["owner_uid"],
            expected_gid=pwd.getpwuid(mapping["owner_uid"]).pw_gid)
    except Exception as rollback_error:
        raise Refused(
            f"{startup_error}; profile startup rollback failed: {rollback_error}") \
            from startup_error
    raise startup_error.with_traceback(startup_error.__traceback__)


def _start_profile_workspace_service(instance, mapping: dict, reporting,
                                     timer, startup_started: float) -> None:
    print("PROFILE_UP phase=workspace_service status=START",
          file=sys.stderr, flush=True)

    def workspace_progress_check(_elapsed: float) -> dict[str, str]:
        state = _profile_start_unit_state(instance.workspace_unit)
        return {"waiting_for": "profile workspace service startup", "unit_state": state}

    command = ["/usr/bin/systemctl", "start", instance.workspace_unit]
    if reporting is None:
        with _best_effort_timed_stage(timer, None):
            result = subprocess.run(
                command, stdin=subprocess.DEVNULL, timeout=45, check=False)
            if result.returncode:
                raise Refused("named profile workspace service failed to start")
            _verify_profile_workspace_started(instance, mapping)
        return
    Stage = reporting.Stage
    with _best_effort_timed_stage(timer, Stage.PROFILE_WORKSPACE_SERVICES):
        result = reporting.run_process(
            command, timeout=45, capture=True, stream=True,
            output_limit=8192, stream_limit=8192,
            reporter=_BestEffortStageProgress(timer),
            stage=Stage.PROFILE_WORKSPACE_SERVICES,
            operation="profile_workspace_service_start", progress_interval=5,
            elapsed_offset_seconds=max(0.0, time.monotonic() - startup_started),
            progress=workspace_progress_check)
        if result.returncode:
            raise Refused("named profile workspace service failed to start")
        _verify_profile_workspace_started(instance, mapping)


def _owner_operation_unlocked(operation: str, name: str | None, runtime_sha: str | None,
                              caller_uid: int, workspace_path: str | None = None,
                              repository: str | None = None, unsafe_recurse: bool = False,
                              reassign: bool = False,
                              expected_profile_identity: dict | None = None,
                              catalog_lock_fd: int | None = None,
                              maintenance_lock_fd: int | None = None,
                              runtime_archive: bytes | None = None,
                              runtime_git_proof: bytes | None = None,
                              managed_artifacts: list[pathlib.Path] | None = None,
                              guest_command: list[str] | None = None,
                              command_timeout_seconds: int = 300,
                              mcp_enabled: bool | None = None,
                              ticket_store: str | None = None,
                              workspace_mode: str | None = None) -> int:
    _require_owner(caller_uid)
    if operation == "runtime-install":
        if runtime_sha is None or runtime_archive is None or runtime_git_proof is None:
            raise Refused("runtime installation request is incomplete")
        _install_runtime_archive(runtime_sha, runtime_archive, runtime_git_proof)
        return 0
    if operation == "install":
        if name is None:
            raise Refused("named profile install requires a profile name")
        if runtime_sha is None:
            raise Refused("named profile install requires a pinned runtime SHA")
        _install_profile(name, runtime_sha, caller_uid,
                         workspace_mode=workspace_mode)
        return 0
    if operation == "update":
        if name is None or runtime_sha is None:
            raise Refused("profile runtime update requires a profile name and target SHA")
        _update_profile_runtime(name, runtime_sha, caller_uid,
                                managed_artifacts=managed_artifacts or [])
        return 0
    if operation == "profiles-list":
        core = _core()
        rows = [_profile_public_record(core, mapping, caller_uid)
                for _name, mapping in sorted(_profile_catalog_mappings().items())]
        print(json.dumps({"profiles": rows}, sort_keys=True, separators=(",", ":")))
        return 0
    if operation == "profiles-show":
        if name is None:
            raise Refused("profile show requires a profile name")
        core = _core()
        try:
            mapping, _instance = core.load_mapping(
                name, expected_owner_uid=caller_uid, require_ready=False)
        except (core.Refused, OSError) as error:
            raise Refused("profile metadata is unavailable or invalid") from error
        print(json.dumps(_profile_public_record(core, mapping, caller_uid),
                         sort_keys=True, separators=(",", ":")))
        return 0
    if operation == "runtime-inventory":
        print(json.dumps(_runtime_inventory(), sort_keys=True, separators=(",", ":")))
        return 0
    if operation == "runtime-prune-dry-run":
        inventory = _runtime_inventory()
        candidates = _runtime_candidates_from_rows(inventory)
        print(json.dumps({"catalog_state": inventory["catalog_state"],
                          "candidates": candidates,
                          "reclaimable_bytes": sum(row["allocated_bytes"]
                                                   for row in candidates)},
                         sort_keys=True, separators=(",", ":")))
        return 0
    if operation == "runtime-prune":
        if maintenance_lock_fd is None:
            raise Refused("runtime pruning has no maintenance lease")
        _runtime_prune(caller_uid, maintenance_lock_fd)
        return 0
    if name is None:
        raise Refused("named profile operation requires a profile name")
    if operation == "reset":
        _reset_profile(name, caller_uid)
        return 0
    if operation == "remove":
        if expected_profile_identity is None:
            _remove_profile(name, caller_uid)
        else:
            _remove_profile(
                name, caller_uid,
                expected_profile_identity=expected_profile_identity)
        return 0
    if operation == "verify":
        print(json.dumps(_verify_profile_readonly(name, caller_uid),
                         sort_keys=True, separators=(",", ":")))
        return 0
    if operation == "down":
        shutdown_deadline = (
            time.monotonic() + 60.0 if expected_profile_identity is not None else None)
        core, mapping, instance = _load_profile(
            name, owner_uid=caller_uid, verify_runtime=False,
            require_ready=True, allow_blank_account_marker=True)
    else:
        if operation in ("ssh", "tui"):
            _profile_route_event(operation, "profile_resolve_started")
        core, mapping, instance = _load_profile(
            name, owner_uid=caller_uid,
            verify_runtime=operation != "status",
            require_ready=operation != "status")
        if operation in ("ssh", "tui"):
            _profile_route_event(operation, "profile_resolved")
    if operation == "status" and mapping["state"] not in ("ready", "unprovisioned"):
        raise Refused("named profile has an incomplete lifecycle transaction")
    unit_states = ({} if operation == "down" else {
        unit: _systemd_state(unit) for unit in (
            instance.vm_unit, instance.proxy_unit,
            instance.workspace_unit, instance.metrics_unit)})
    vm_state = unit_states.get(instance.vm_unit)
    if operation == "mcp":
        if mapping["state"] != "ready":
            raise Refused("native MCP settings require a provisioned ready profile")
        if type(mcp_enabled) is not bool:
            raise Refused("native MCP settings request is missing its enabled state")
        try:
            settings_payload = _mcp_settings_policy().encode_settings(
                enabled=mcp_enabled, ticket_store=ticket_store)
        except ValueError as error:
            raise Refused(f"native MCP settings request is invalid: {error}") from error
        _require_profile_units_stopped(instance)
        current_sha = mapping["runtime"]["sha"]
        manifest_sha = mapping["runtime"]["manifest_sha256"]
        _profile_guest_launcher_update(
            instance, mapping, manifest_sha, current_sha, manifest_sha,
            source_runtime_sha=current_sha,
            mcp_settings_payload=settings_payload)
        print(f"Native MCP settings for profile {name} are now "
              f"{'enabled' if mcp_enabled else 'disabled'}; ticket data was not changed.")
        return 0
    if operation == "up":
        startup_started = time.monotonic()
        reporting, timer = _optional_stage_reporting()
        print("PROFILE_UP phase=workspace_preflight status=START",
              file=sys.stderr, flush=True)
        with _best_effort_timed_stage(
                timer, reporting.Stage.PROFILE_PREFLIGHT if reporting is not None else None):
            _require_recorded_workspace_account(mapping)
            if any(state not in ("inactive", "failed") for state in unit_states.values()):
                raise Refused("named profile services are active or transitioning")
            mapping, instance = _prepare_profile_workspace(
                core, mapping, instance, workspace_path=workspace_path,
                repository=repository, unsafe_recurse=unsafe_recurse, reassign=reassign)
    if operation == "status":
        workspace_state = ("guest-local" if _guest_local_workspace(mapping)
                           else "assigned" if _host_assigned_workspace(mapping)
                           else "unassigned")
        print(f"Profile: {name}\nState: {mapping['state']}\n"
              f"Runtime: {mapping['runtime']['sha']}\n"
              f"VM: {vm_state}\nProxy: {unit_states[instance.proxy_unit]}\n"
              f"Workspace service: {unit_states[instance.workspace_unit]}\n"
              f"Metrics service: {unit_states[instance.metrics_unit]}\n"
              f"Workspace: {workspace_state}")
        return 0
    if operation == "up":
        admission_fd = _take_host_admission_lock(exclusive=True)
        handoff_state = "inactive"
        handoff_pending = False
        service_start_attempted = False
        admission_error = None
        try:
            # Revalidate all mutable state only after the exclusive admission
            # lease is held. Singleton component guards take this lock shared.
            core, current, current_instance = _load_profile(
                name, owner_uid=caller_uid, verify_runtime=True, require_ready=True)
            if current != mapping or not _same_instance_descriptor(current_instance, instance):
                raise Refused("profile changed before host admission; retry the start")
            unit_states = {unit: _systemd_state(unit) for unit in _profile_unit_names(instance)}
            if any(state not in ("inactive", "failed") for state in unit_states.values()):
                raise Refused("named profile services became active or transitioning before admission")
            _admit_profile_start(core, mapping, instance)
            if catalog_lock_fd is not None:
                fcntl.flock(catalog_lock_fd, fcntl.LOCK_UN)
            _ensure_runtime_dirs(instance)
            host_workspace = _host_assigned_workspace(mapping)
            if host_workspace:
                _verify_profile_virtiofs_root()
            _migrate_profile_vm_unit_umask(instance)
            _verify_profile_workspace_configuration(instance, mapping)
            _verify_owner_ssh_artifacts(mapping, instance)
            _cleanup_proxy_port_file(instance)
            if host_workspace:
                _cleanup_workspace_socket(instance)
            _cleanup_qmp_socket(instance)
            _prepare_guest_readiness_credentials(instance, mapping)
            service_start_attempted = True
            if host_workspace:
                _start_profile_workspace_service(
                    instance, mapping, reporting, timer, startup_started)
            else:
                print("PROFILE_UP phase=workspace_service status=SKIP mode=guest-local",
                      file=sys.stderr, flush=True)
            print("PROFILE_UP phase=vm_start_handoff status=START",
                  file=sys.stderr, flush=True)
            handoff_observation = {"unit_state": "starting"}

            def handoff_progress_check(_elapsed: float) -> dict[str, str]:
                state = _profile_start_unit_state(instance.vm_unit)
                handoff_observation["unit_state"] = state
                return {"waiting_for": "systemd VM start handoff", "unit_state": state}

            handoff_command = [
                "/usr/bin/systemctl", "start", "--no-block", instance.vm_unit]
            if reporting is None:
                with _best_effort_timed_stage(timer, None):
                    start_request = subprocess.run(
                        handoff_command, stdin=subprocess.DEVNULL, timeout=45, check=False)
                    if start_request.returncode:
                        raise Refused("named profile VM start request failed")
            else:
                Stage = reporting.Stage
                with _best_effort_timed_stage(
                        timer, Stage.PROFILE_VM_START_HANDOFF):
                    start_request = reporting.run_process(
                        handoff_command, timeout=45, capture=True, stream=True,
                        output_limit=8192, stream_limit=8192,
                        reporter=_BestEffortStageProgress(timer),
                        stage=Stage.PROFILE_VM_START_HANDOFF,
                        operation="profile_vm_start_handoff", progress_interval=5,
                        elapsed_offset_seconds=max(
                            0.0, time.monotonic() - startup_started),
                        progress=handoff_progress_check)
                    if start_request.returncode:
                        raise Refused("named profile VM start request failed")
            print("PROFILE_UP phase=vm_start_handoff status=REQUESTED",
                  file=sys.stderr, flush=True)
            handoff_state, handoff_pending = _wait_profile_start_handoff(instance.vm_unit)
            if handoff_state == "inactive" and not handoff_pending:
                raise Refused("named profile VM start did not enter systemd")
        except BaseException as error:
            admission_error = error
        finally:
            os.close(admission_fd)

        if admission_error is not None:
            if service_start_attempted:
                _rollback_failed_profile_start(
                    instance, mapping, admission_error)
            raise admission_error

        if handoff_state == "failed":
            _rollback_failed_profile_start(
                instance, mapping,
                Refused("named profile VM failed before activation"))
        readiness_stage = (reporting.Stage.PROFILE_VM_START_READINESS
                           if reporting is not None else None)
        stage_started = _start_best_effort_stage(timer, readiness_stage)
        print("PROFILE_UP phase=vm_start_readiness status=WAITING_FOR_STRICT_SSH",
              file=sys.stderr, flush=True)
        readiness_observation = {"unit_state": handoff_state}

        def readiness_check(_elapsed: float) -> dict[str, str]:
            state = _profile_start_unit_state(instance.vm_unit)
            readiness_observation["unit_state"] = state
            return {
                "waiting_for": "strict guest SSH readiness",
                "unit_state": state,
            }

        try:
            if reporting is None:
                result = subprocess.run(
                    ["/usr/bin/systemctl", "start", instance.vm_unit],
                    stdin=subprocess.DEVNULL, timeout=1000, check=False)
            else:
                Stage = reporting.Stage
                result = reporting.run_process(
                    ["/usr/bin/systemctl", "start", instance.vm_unit],
                    timeout=1000, capture=True, stream=False,
                    output_limit=8192, reporter=_BestEffortStageProgress(timer),
                    stage=Stage.PROFILE_VM_START_READINESS,
                    operation="profile_vm_start_readiness",
                    progress_interval=15,
                    elapsed_offset_seconds=max(
                        0.0, time.monotonic() - startup_started),
                    progress=readiness_check)
        except OSError as error:
            _finish_best_effort_stage(timer, readiness_stage, stage_started, "FAIL")
            _rollback_failed_profile_start(instance, mapping, error)
        except subprocess.TimeoutExpired as error:
            _finish_best_effort_stage(timer, readiness_stage, stage_started, "FAIL")
            timeout_error = Refused("named profile readiness wait timed out")
            _rollback_failed_profile_start(
                instance, mapping, timeout_error,
                require_definitive_vm_failure=True, startup_cause=error)
            raise timeout_error from error
        except BaseException:
            _finish_best_effort_stage(timer, readiness_stage, stage_started, "FAIL")
            raise
        _finish_best_effort_stage(
            timer, readiness_stage, stage_started,
            "PASS" if result.returncode == 0 else "FAIL")
        if result.returncode:
            _rollback_failed_profile_start(
                instance, mapping, Refused("named profile VM failed to start"))
        print(f"Named profile {name} is running and passed strict host-key-pinned SSH readiness.")
        return 0
    if operation == "down":
        reporting, timer = _optional_stage_reporting()
        with _best_effort_timed_stage(
                timer, reporting.Stage.PROFILE_GRACEFUL_SHUTDOWN
                if reporting is not None else None):
            stop_result = _stop_profile_systemd_units(
                instance, deadline=shutdown_deadline, mapping=mapping,
                expected_profile_identity=expected_profile_identity,
                catalog_fd=catalog_lock_fd)
            if stop_result.returncode:
                raise Refused("named profile graceful stop failed; evidence was retained")
        with _best_effort_timed_stage(
                timer, reporting.Stage.PROFILE_FINAL_CLEANUP
                if reporting is not None else None):
            _stop_deadline_remaining(
                stop_result.deadline, action="profile down before artifact cleanup")
            _check_profile_jobs(
                _profile_unit_names(instance), deadline=stop_result.deadline)
            _cleanup_stopped_profile_artifacts(
                instance, allow_missing_runtime=True, deadline=stop_result.deadline)
            _require_profile_shutdown_terminal(instance, deadline=stop_result.deadline)
            if expected_profile_identity is not None:
                _require_profile_cleanup_identity(
                    mapping, instance, expected_profile_identity,
                    deadline=stop_result.deadline, catalog_fd=catalog_lock_fd)
        print(f"Named profile {name} is stopped; persistent state was retained.")
        return 0
    if operation == "exec":
        if vm_state != "active":
            raise Refused("named profile VM must be active before guest command execution")
        _verify_owner_ssh_artifacts(mapping, instance)
        owner = pwd.getpwuid(caller_uid)
        with _system_vm_lease(instance, mapping) as lifecycle:
            validate_command = getattr(lifecycle, "guest_command_shell_line", None)
            run_command = getattr(lifecycle, "run_guest_command", None)
            if not callable(validate_command) or not callable(run_command):
                raise Refused("the profile's pinned runtime does not support guest exec")
            try:
                validate_command(guest_command, command_timeout_seconds)
            except lifecycle.Refused as error:
                raise Refused(f"guest command request was refused: {error}") from error
            os.environ.clear()
            os.environ.update({"PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                               "HOME": owner.pw_dir,
                               "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"})
            if maintenance_lock_fd is not None:
                fcntl.flock(maintenance_lock_fd, fcntl.LOCK_UN)
            _drop_privileges(owner, [])
            try:
                return run_command(
                    guest_command, timeout_seconds=command_timeout_seconds,
                    ssh_port=instance.ssh_port, identity_file=instance.control_key,
                    known_hosts=instance.known_hosts,
                    expected_identity_uid=owner.pw_uid,
                    runtime_directory=pathlib.Path(f"/run/user/{owner.pw_uid}"),
                    expected_runtime_uid=owner.pw_uid)
            except lifecycle.Refused as error:
                raise Refused(f"guest command SSH was refused: {error}") from error
    if operation in ("ssh", "tui", "auth"):
        if vm_state != "active":
            raise Refused("named profile VM must be active before SSH, auth, or TUI")
        _verify_owner_ssh_artifacts(mapping, instance)
        owner = pwd.getpwuid(caller_uid)
        if operation == "auth":
            with _system_vm_lease(instance, mapping):
                return _profile_browser_auth(mapping, instance)
        _profile_route_event(operation, "ssh_artifacts_verified")
        _profile_route_event(operation, "runtime_lease_wait")
        with _system_vm_lease(instance, mapping) as lifecycle:
            _profile_route_event(operation, "runtime_lease_acquired")
            terminal_fd = _inherited_interactive_terminal_fd()
            _profile_route_event(operation, "terminal_stdio_verified")
            term = os.environ.get("TERM", "")
            os.environ.clear()
            os.environ.update({"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": owner.pw_dir,
                               "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"})
            if re.fullmatch(r"[A-Za-z0-9_.+-]{1,64}", term):
                os.environ["TERM"] = term
            if maintenance_lock_fd is not None:
                fcntl.flock(maintenance_lock_fd, fcntl.LOCK_UN)
            _drop_privileges(owner, [])
            _profile_route_event(operation, "privileges_dropped")
            remote_command = ("/usr/local/bin/lm-opencode" if operation == "tui"
                              else "/bin/bash -l")
            run_interactive = getattr(lifecycle, "run_interactive_guest_ssh", None)
            if not callable(run_interactive):
                raise Refused("the profile's pinned runtime does not support interactive SSH")
            arguments = {
                "terminal_fd": terminal_fd,
                "ssh_port": instance.ssh_port, "identity_file": instance.control_key,
                "known_hosts": instance.known_hosts,
                "expected_identity_uid": owner.pw_uid,
                "runtime_directory": pathlib.Path(f"/run/user/{owner.pw_uid}"),
                "expected_runtime_uid": owner.pw_uid,
            }
            # New runtimes can report the real post-Popen boundary. Older
            # pinned runtimes remain usable through the same inherited FD but
            # are not credited with an unobserved SSH-start event.
            if "on_exec_started" in inspect.signature(run_interactive).parameters:
                arguments["on_exec_started"] = lambda: _profile_route_event(
                    operation, "ssh_exec_started")
            result = run_interactive(remote_command, **arguments)
            _profile_route_event(
                operation, "ssh_exec_returned",
                status=(result if type(result) is int and 0 <= result <= 255 else None))
            return result
    raise Refused("unsupported named profile owner operation")


def _runtime_guest_launcher_assets(profile_instance, runtime_sha: str,
                                   manifest_sha256: str
                                   ) -> dict[str, tuple[bytes, str, str]]:
    """Read every normalized managed guest asset from a verified runtime contract."""
    instance = (profile_instance
                if getattr(profile_instance, "runtime_sha", runtime_sha) == runtime_sha
                else dataclasses.replace(profile_instance, runtime_sha=runtime_sha))
    path, source = _runtime_module_source(
        instance, "lib/vm/parent-session-contract.py", manifest_sha256)
    module_name = f"profile_control_guest_launchers_{runtime_sha}"
    loader = _VerifiedRuntimeSourceLoader(module_name, path, source)
    spec = importlib.util.spec_from_file_location(module_name, path, loader=loader)
    if spec is None:
        raise Refused("pinned guest session contract could not be loaded for runtime update")
    module = importlib.util.module_from_spec(spec)
    try:
        loader.exec_module(module)
        asset_builder = getattr(module, "add_protected_session", None)
        if not callable(asset_builder):
            raise Refused("pinned guest session contract omits managed asset contract")
        guest_local = getattr(instance, "workspace_mode", "host-assigned") == "guest-local"
        rendered = asset_builder(
            {"write_files": []}, host_private="migration-placeholder-private",
            host_public="ssh-ed25519 AAAA migration-placeholder",
            control_public="ssh-ed25519 AAAA migration-placeholder",
            workspace_path=("/home/mester/workspace" if guest_local else "/workspace"),
            **({"include_metrics_plugin": True} if guest_local else {}))
    except Refused:
        raise
    except BaseException as error:
        raise Refused("pinned guest session contract could not derive managed assets") from error
    if (type(rendered) is not dict or type(rendered.get("write_files")) is not list):
        raise Refused("pinned guest session contract returned malformed managed assets")
    result: dict[str, tuple[bytes, str, str]] = {}
    for row in rendered["write_files"]:
        if type(row) is not dict:
            raise Refused("pinned guest session contract returned a malformed asset entry")
        asset_path = row.get("path")
        if (not isinstance(asset_path, str) or not asset_path.startswith("/")
                or "\x00" in asset_path
                or str(pathlib.PurePosixPath(asset_path)) != asset_path
                or ".." in pathlib.PurePosixPath(asset_path).parts):
            raise Refused("pinned guest session contract returned an invalid asset path")
        if asset_path in result:
            raise Refused("pinned guest session contract duplicates a managed asset")
        owner = row.get("owner")
        mode = row.get("permissions")
        content = row.get("content")
        if (not isinstance(owner, str) or re.fullmatch(r"[a-zA-Z0-9_-]+:[a-zA-Z0-9_-]+", owner) is None
                or not isinstance(mode, str) or re.fullmatch(r"0[0-7]{3}", mode) is None
                or type(content) is not str):
            raise Refused("pinned guest session contract has unsupported managed asset metadata")
        try:
            if row.get("encoding") == "b64":
                payload = base64.b64decode(content, validate=True)
            elif row.get("encoding") is None:
                payload = content.encode("utf-8", errors="strict")
            else:
                raise Refused("pinned guest session contract has unsupported asset encoding")
        except UnicodeError as error:
            raise Refused("pinned guest session contract has invalid managed asset text") from error
        except ValueError as error:
            raise Refused("pinned guest session contract has invalid base64 asset content") from error
        if not 1 <= len(payload) <= 1024 * 1024:
            raise Refused("pinned guest session contract has an unsupported managed asset size")
        result[asset_path] = (payload, owner, mode)
    return result


def _managed_component_contract_from_version_asset(asset: tuple[bytes, str] | None) -> dict:
    if asset is None:
        raise Refused("verified target runtime omits its managed-component contract")
    try:
        tree = ast.parse(asset[0].decode("utf-8", errors="strict"))
        values = [statement.value for statement in tree.body
                  if isinstance(statement, ast.Assign)
                  and any(isinstance(target, ast.Name)
                          and target.id == "MANAGED_COMPONENT_CONTRACT"
                          for target in statement.targets)]
        if len(values) != 1:
            raise ValueError("contract assignment is not unique")
        contract = ast.literal_eval(values[0])
    except (UnicodeError, SyntaxError, ValueError, TypeError) as error:
        raise Refused("target managed-component contract is not literal verified data") from error
    if (type(contract) is not dict or set(contract) != {"schema_version", "components"}
            or contract.get("schema_version") != 1
            or not isinstance(contract.get("components"), list)
            or len(contract["components"]) != 1):
        raise Refused("target managed-component contract has an unsupported schema")
    component = contract["components"][0]
    required = {"component_id", "adapter", "version", "package_name", "layout",
                "platform", "expected_version_output", "accepted_source_versions",
                "data_compatibility", "artifacts"}
    if (type(component) is not dict or set(component) != required
            or component.get("component_id") != "opencode"
            or component.get("adapter") != "opencode-npm-linux-x64-v1"
            or component.get("layout") != "npm-global-opencode-cli-v1"
            or component.get("platform") != "linux-x64-glibc"
            or component.get("package_name") != "@opencode/cli"
            or not isinstance(component.get("version"), str)
            or re.fullmatch(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)",
                            component["version"]) is None
            or component.get("expected_version_output") != f"opencode v{component['version']}"
            or not isinstance(component.get("accepted_source_versions"), list)
            or not component["accepted_source_versions"]
            or any(not isinstance(version, str)
                   or re.fullmatch(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)",
                                   version) is None
                   for version in component["accepted_source_versions"])
            or len(set(component["accepted_source_versions"]))
            != len(component["accepted_source_versions"])
            or component["version"] not in component["accepted_source_versions"]):
        raise Refused("target managed-component contract is outside the fixed OpenCode adapter")
    compatibility = component["data_compatibility"]
    if (type(compatibility) is not dict
            or set(compatibility) != {"id", "no_binary_rollback_after_first_launch"}
            or not isinstance(compatibility.get("id"), str)
            or re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", compatibility["id"]) is None
            or compatibility.get("no_binary_rollback_after_first_launch") is not True):
        raise Refused("target managed-component data-compatibility declaration is invalid")
    artifacts = component["artifacts"]
    if (not isinstance(artifacts, list)
            or [row.get("role") for row in artifacts if type(row) is dict]
            != ["cli-package", "linux-x64-package", "linux-x64-baseline-package"]):
        raise Refused("target managed-component artifact roles are unsupported")
    for artifact in artifacts:
        if (type(artifact) is not dict
                or set(artifact) != {"role", "name", "version", "url", "integrity",
                                    "length", "members"}
                or artifact.get("version") != component["version"]
                or not isinstance(artifact.get("name"), str)
                or not isinstance(artifact.get("url"), str)
                or not artifact["url"].startswith("https://registry.npmjs.org/")
                or not isinstance(artifact.get("integrity"), str)
                or re.fullmatch(r"sha512-[A-Za-z0-9+/]{86}==",
                                artifact["integrity"]) is None
                or type(artifact.get("length")) is not int
                or not 1 <= artifact["length"] <= 192 * 1024 * 1024
                or not isinstance(artifact.get("members"), list)
                or not 1 <= len(artifact["members"]) <= 4):
            raise Refused("target managed-component artifact declaration is invalid")
        for member in artifact["members"]:
            if (type(member) is not dict or set(member) != {"path", "length", "mode"}
                    or member.get("path") not in (
                        "package/package.json", "package/postinstall.mjs",
                        "package/bin/opencode.exe", "package/bin/opencode")
                    or type(member.get("length")) is not int
                    or not 1 <= member["length"] <= 512 * 1024 * 1024
                    or member.get("mode") not in (0o644, 0o755)):
                raise Refused("target managed-component member declaration is invalid")
    return component


def _managed_component_transition(source_package: dict, target: dict) -> dict:
    if (type(source_package) is not dict
            or source_package.get("name") != target["package_name"]
            or source_package.get("version") not in target["accepted_source_versions"]):
        raise Refused("installed OpenCode package is not a recognized source contract")
    return {
        "component_id": target["component_id"],
        "source_version": source_package["version"],
        "target_version": target["version"],
        "adapter": target["adapter"],
        "data_compatibility": target["data_compatibility"]["id"],
        "artifacts": target["artifacts"],
    }


def _stream_sha512(path: pathlib.Path, *, expected_size: int,
                   expected_uid: int = 0, expected_gid: int = 0) -> str:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise Refused("managed-component artifact is unavailable") from error
    digest = hashlib.sha512()
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != expected_uid
                or info.st_gid != expected_gid
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or info.st_size != expected_size):
            raise Refused("managed-component artifact has unsafe metadata or length")
        while block := os.read(fd, 1024 * 1024):
            digest.update(block)
    finally:
        os.close(fd)
    return "sha512-" + base64.b64encode(digest.digest()).decode("ascii")


def _preflight_tar_headers(path: pathlib.Path, artifact: dict) -> None:
    """Reject extension/special headers and bound all gzip expansion up front."""
    expected = artifact["members"]
    expanded_limit = (sum(row["length"] for row in expected)
                      + (len(expected) + 12) * 1024)
    expanded = 0

    def read_exact(stream, size: int) -> bytes:
        nonlocal expanded
        chunks = bytearray()
        while len(chunks) < size:
            block = stream.read(min(64 * 1024, size - len(chunks)))
            if not block:
                raise Refused("managed-component gzip tar stream is truncated")
            expanded += len(block)
            if expanded > expanded_limit:
                raise Refused("managed-component gzip expansion exceeds its fixed bound")
            chunks.extend(block)
        return bytes(chunks)

    try:
        with open(path, "rb", buffering=0) as compressed:
            with gzip.GzipFile(fileobj=compressed, mode="rb") as stream:
                for index, declaration in enumerate(expected):
                    header = read_exact(stream, 512)
                    if header == bytes(512):
                        raise Refused("managed-component archive ended before its declared members")
                    typeflag = header[156:157]
                    if typeflag not in (b"\0", b"0"):
                        raise Refused("managed-component archive extension or special header is forbidden")
                    try:
                        name = header[:100].split(b"\0", 1)[0].decode("ascii", errors="strict")
                        prefix = header[345:500].split(b"\0", 1)[0].decode("ascii", errors="strict")
                        mode_text = header[100:108].strip(b" \0") or b"0"
                        size_text = header[124:136].strip(b" \0") or b"0"
                        mode = int(mode_text, 8)
                        size = int(size_text, 8)
                    except (UnicodeError, ValueError) as error:
                        raise Refused("managed-component tar header is malformed") from error
                    if prefix:
                        name = prefix + "/" + name
                    if (name != declaration["path"] or mode & 0o777 != declaration["mode"]
                            or size != declaration["length"]):
                        raise Refused("managed-component tar header differs from its declaration")
                    to_skip = ((size + 511) // 512) * 512
                    while to_skip:
                        block = read_exact(stream, min(to_skip, 1024 * 1024))
                        to_skip -= len(block)
                first_end = read_exact(stream, 512)
                second_end = read_exact(stream, 512)
                if first_end != bytes(512) or second_end != bytes(512):
                    raise Refused("managed-component tar end marker is malformed")
                # Standard tar writers pad to a 10 KiB boundary. Permit only a
                # bounded all-zero tail; no hidden headers/data may follow.
                tail = 0
                while block := stream.read(1024):
                    tail += len(block)
                    expanded += len(block)
                    if tail > 10 * 1024 or expanded > expanded_limit:
                        raise Refused("managed-component tar has excessive trailing expansion")
                    if any(block):
                        raise Refused("managed-component tar contains trailing nonzero data")
    except (OSError, EOFError, gzip.BadGzipFile) as error:
        raise Refused("managed-component artifact is not a bounded valid gzip tar stream") from error


def _inspect_managed_component_artifacts(
        paths: list[pathlib.Path], component: dict,
        temporary_directory: pathlib.Path, *, expected_uid: int = 0) -> dict:
    if len(paths) != len(component["artifacts"]):
        raise Refused("managed-component artifact count differs from the target contract")
    if sum(row["length"] for row in component["artifacts"]) > 512 * 1024 * 1024:
        raise Refused("managed-component artifact total exceeds its fixed bound")
    try:
        free = os.statvfs(temporary_directory)
    except OSError as error:
        raise Refused("managed-component extraction space is unavailable") from error
    expanded = sum(member["length"] for artifact in component["artifacts"]
                   for member in artifact["members"])
    if free.f_bavail * free.f_frsize < min(expanded, 768 * 1024 * 1024):
        raise Refused("host lacks bounded temporary space for verified component materialization")
    observed: dict[str, dict] = {}
    for path, artifact in zip(paths, component["artifacts"], strict=True):
        if (_stream_sha512(path, expected_size=artifact["length"],
                           expected_uid=expected_uid, expected_gid=os.getgid()
                           if expected_uid == os.getuid() else 0)
                != artifact["integrity"]):
            raise Refused("managed-component artifact digest differs from the target contract")
        _preflight_tar_headers(path, artifact)
        expected = artifact["members"]
        member_count = 0
        expanded_bytes = 0
        package_data = None
        try:
            archive = tarfile.open(path, mode="r|gz")
            try:
                for member in archive:
                    if member_count >= len(expected):
                        raise Refused("managed-component archive exceeds its declared member count")
                    declaration = expected[member_count]
                    member_count += 1
                    if (not member.isfile() or member.issym() or member.islnk()
                            or member.isdev() or member.name.startswith("/")
                            or ".." in pathlib.PurePosixPath(member.name).parts
                            or "\\" in member.name
                            or member.name != declaration["path"]
                            or type(member.size) is not int or member.size != declaration["length"]
                            or (member.mode & 0o777) != declaration["mode"]):
                        raise Refused("managed-component archive member inventory differs")
                    expanded_bytes += member.size
                    if expanded_bytes > sum(row["length"] for row in expected):
                        raise Refused("managed-component archive expansion exceeds its declaration")
                    if member.name == "package/package.json":
                        output_name = "package.json"
                    elif member.name == "package/postinstall.mjs":
                        output_name = "postinstall.mjs"
                    elif member.name == "package/bin/opencode":
                        output_name = "opencode"
                    elif member.name == "package/bin/opencode.exe":
                        output_name = "opencode.exe"
                    else:
                        raise Refused("managed-component archive contains an unrecognized member")
                    source = archive.extractfile(member)
                    if source is None:
                        raise Refused("managed-component archive member is unreadable")
                    output = temporary_directory / f"{artifact['role']}-{output_name}"
                    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                                 | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
                    digest = hashlib.sha256()
                    copied = 0
                    package_bytes = bytearray() if output_name == "package.json" else None
                    try:
                        with os.fdopen(fd, "wb", buffering=0) as destination:
                            while block := source.read(1024 * 1024):
                                copied += len(block)
                                if copied > declaration["length"]:
                                    raise Refused("managed-component member expanded beyond its bound")
                                digest.update(block)
                                if package_bytes is not None:
                                    package_bytes.extend(block)
                                    if len(package_bytes) > 64 * 1024:
                                        raise Refused("managed-component package metadata exceeds its bound")
                                destination.write(block)
                            if copied != declaration["length"]:
                                raise Refused("managed-component archive member is truncated")
                            os.fsync(destination.fileno())
                    finally:
                        source.close()
                    if package_bytes is not None:
                        try:
                            package_data = json.loads(package_bytes)
                        except (UnicodeError, json.JSONDecodeError) as error:
                            raise Refused("managed-component package metadata is malformed") from error
                        if (type(package_data) is not dict
                                or package_data.get("name") != artifact["name"]
                                or package_data.get("version") != component["version"]):
                            raise Refused("managed-component archive package identity differs")
                    if output_name == "opencode":
                        with open(output, "rb") as binary:
                            header = binary.read(20)
                        if (len(header) != 20 or header[:4] != b"\x7fELF"
                                or int.from_bytes(header[18:20], "little") != 62):
                            raise Refused("target OpenCode binary is not a Linux x86-64 ELF")
                    observed[artifact["role"] + ":" + output_name] = {
                        "path": output, "length": member.size,
                        "mode": member.mode & 0o777, "sha256": digest.hexdigest(),
                        "package": package_data,
                    }
            finally:
                archive.close()
        except (OSError, EOFError, tarfile.TarError) as error:
            raise Refused("managed-component artifact is not a bounded gzip tar stream") from error
        if member_count != len(expected) or package_data is None:
            raise Refused("managed-component archive member inventory is incomplete")
    return observed


def _runtime_guest_launcher_payloads(
        contract: dict[str, tuple[bytes, str, str]], *,
        allow_missing_paths: frozenset[str] = frozenset()) -> dict[str, tuple[bytes, str]]:
    """Select payloads only within the fixed writable guest-asset boundary."""
    result: dict[str, tuple[bytes, str]] = {}
    for path, expected_mode in PROFILE_UPDATABLE_GUEST_ASSETS.items():
        asset = contract.get(path)
        if asset is None and path in allow_missing_paths:
            continue
        if (asset is None or asset[1] != "root:root"
                or asset[2] != f"{expected_mode:04o}"
                or not 1 <= len(asset[0]) <= _profile_guest_asset_max_bytes(path)):
            raise Refused("verified runtime omits or changes a supported writable guest asset")
        result[path] = (asset[0], asset[2])
    return result


def _verify_profile_guest_out_of_scope_assets(
        handle, contract: dict[str, tuple[bytes, str, str]]) -> None:
    """Require every non-writable managed asset to match the target contract."""
    checked_directories: set[str] = set()
    for path, (expected_content, owner, mode_text) in contract.items():
        if path in PROFILE_UPDATABLE_GUEST_ASSETS:
            continue
        if owner != "root:root":
            raise Refused("out-of-scope managed guest asset has unsupported ownership")
        parent = pathlib.PurePosixPath(path).parent
        parents = []
        while str(parent) not in (".", "/"):
            parents.append(str(parent))
            parent = parent.parent
        for directory in reversed(parents):
            if directory in checked_directories:
                continue
            directory_info = _guestfs_stat(handle, directory)
            if (not stat.S_ISDIR(directory_info["st_mode"])
                    or (directory_info["st_uid"], directory_info["st_gid"]) != (0, 0)
                    or directory_info["st_mode"] & (stat.S_IWGRP | stat.S_IWOTH)):
                raise Refused("out-of-scope managed guest asset directory is unsafe")
            checked_directories.add(directory)
        mode = int(mode_text, 8)
        info = _guestfs_stat(handle, path)
        content = _guestfs_read_regular_file(
            handle, path, info, expected_mode=mode, max_bytes=1024 * 1024)
        if content != expected_content:
            raise Refused("out-of-scope managed guest asset differs from target contract")


def _guestfs_stat(handle, path: str) -> dict[str, int]:
    """Return a validated libguestfs stat record for one exact guest path."""
    try:
        value = handle.lstatns(path)
    except Exception as error:
        raise Refused("managed guest launcher path is unavailable") from error
    fields = ("st_dev", "st_mode", "st_nlink", "st_uid", "st_gid", "st_size", "st_ino")
    if (type(value) is not dict
            or any(type(value.get(field)) is not int for field in fields)):
        raise Refused("libguestfs returned malformed file metadata")
    return value


def _guestfs_read_regular_file(handle, path: str, info: dict[str, int], *,
                               expected_mode: int, max_bytes: int) -> bytes:
    if (not stat.S_ISREG(info["st_mode"]) or info["st_nlink"] != 1
            or (info["st_uid"], info["st_gid"]) != (0, 0)
            or stat.S_IMODE(info["st_mode"]) != expected_mode
            or not 0 <= info["st_size"] <= max_bytes):
        raise Refused("managed guest launcher has unsafe type, owner, mode, links, or size")
    try:
        content = handle.read_file(path)
    except Exception as error:
        raise Refused("managed guest launcher could not be read") from error
    if not isinstance(content, bytes) or len(content) != info["st_size"]:
        raise Refused("managed guest launcher changed while it was read")
    return content


def _guestfs_file_exists(handle, path: str) -> bool:
    try:
        if handle.is_symlink(path):
            raise Refused(f"managed guest update staging path is a symlink: {path}")
        return bool(handle.exists(path))
    except Refused:
        raise
    except Exception as error:
        raise Refused("managed guest update staging path could not be inspected") from error


def _sync_profile_guest_launchers(handle, old_assets: dict[str, tuple[bytes, str]],
                                  new_assets: dict[str, tuple[bytes, str]], *,
                                  apply: bool = True) -> None:
    """Replace only contract-derived guest assets using direct libguestfs APIs."""
    new_paths = set(new_assets)
    old_paths = set(old_assets)
    missing_old = set(PROFILE_UPDATABLE_GUEST_ASSETS) - old_paths
    if (new_paths != set(PROFILE_UPDATABLE_GUEST_ASSETS)
            or not old_paths <= set(PROFILE_UPDATABLE_GUEST_ASSETS)
            or not missing_old <= PROFILE_OPTIONAL_OLD_GUEST_ASSETS):
        raise Refused("compatible runtimes do not declare the exact managed asset set")
    directories = {"/"}
    for path in PROFILE_UPDATABLE_GUEST_ASSETS:
        parent = pathlib.PurePosixPath(path).parent
        while str(parent) not in (".", "/"):
            directories.add(str(parent))
            parent = parent.parent
    missing_directories: list[str] = []
    for directory in sorted(directories, key=lambda item: (item.count("/"), item)):
        if directory == "/etc/opencode/plugins/little-mester-logo" \
                and not _guestfs_file_exists(handle, directory):
            missing_directories.append(directory)
            continue
        info = _guestfs_stat(handle, directory)
        if (not stat.S_ISDIR(info["st_mode"]) or (info["st_uid"], info["st_gid"]) != (0, 0)
                or info["st_mode"] & (stat.S_IWGRP | stat.S_IWOTH)):
            raise Refused("managed guest asset directory has unsafe metadata")

    observed: dict[str, tuple[dict[str, int] | None, str | None, bytes, str, str]] = {}
    stale_temporaries: list[str] = []
    for path, expected_mode in PROFILE_UPDATABLE_GUEST_ASSETS.items():
        old = old_assets.get(path)
        new = new_assets.get(path)
        if new is None or not isinstance(new[0], bytes) \
                or new[1] != f"{expected_mode:04o}" \
                or not 1 <= len(new[0]) <= _profile_guest_asset_max_bytes(path):
            raise Refused("compatible runtime does not declare the exact managed asset set")
        if old is None:
            if path not in PROFILE_OPTIONAL_OLD_GUEST_ASSETS:
                raise Refused("compatible runtime omits a required historical managed asset")
        elif (not isinstance(old[0], bytes) or old[1] != f"{expected_mode:04o}"
              or not 1 <= len(old[0]) <= _profile_guest_asset_max_bytes(path)):
            raise Refused("compatible runtime has malformed historical managed asset data")
        exists = _guestfs_file_exists(handle, path)
        asset_info: dict[str, int] | None = _guestfs_stat(handle, path) if exists else None
        if not exists and (old is not None or path not in PROFILE_OPTIONAL_OLD_GUEST_ASSETS):
            raise Refused("managed guest asset is missing from its supported source state")
        content = (_guestfs_read_regular_file(
            handle, path, asset_info, expected_mode=expected_mode,
            max_bytes=_profile_guest_asset_max_bytes(path))
            if asset_info is not None else None)
        current_digest: str | None = (
            hashlib.sha256(content).hexdigest() if content is not None else None)
        new_digest = hashlib.sha256(new[0]).hexdigest()
        accepted = {new_digest, *PROFILE_LEGACY_GUEST_ASSET_SHA256.get(path, ())}
        if old is not None:
            accepted.add(hashlib.sha256(old[0]).hexdigest())
        if current_digest is not None and current_digest not in accepted:
            raise Refused("current managed guest asset bytes are not a supported migration source")
        temporary = path + ".lm-profile-update"
        if _guestfs_file_exists(handle, temporary):
            temporary_info = _guestfs_stat(handle, temporary)
            temporary_mode = stat.S_IMODE(temporary_info["st_mode"])
            if temporary_mode not in (0o600, expected_mode):
                raise Refused("existing temporary launcher has an unsafe mode")
            temporary_content = _guestfs_read_regular_file(
                handle, temporary, temporary_info,
                expected_mode=temporary_mode,
                max_bytes=_profile_guest_asset_max_bytes(path))
            if not new[0].startswith(temporary_content):
                raise Refused("existing temporary asset is not an interrupted exact-target write")
            stale_temporaries.append(temporary)
        observed[path] = (asset_info, current_digest, new[0], new_digest, temporary)

    # Complete all target and temporary-file preflight before changing anything.
    if not apply:
        return
    for directory in missing_directories:
        try:
            handle.mkdir(directory)
            handle.chown(0, 0, directory)
            handle.chmod(0o755, directory)
        except Exception as error:
            raise Refused("managed guest plugin directory could not be created safely") from error
        info = _guestfs_stat(handle, directory)
        if (not stat.S_ISDIR(info["st_mode"])
                or (info["st_uid"], info["st_gid"]) != (0, 0)
                or stat.S_IMODE(info["st_mode"]) != 0o755):
            raise Refused("created managed guest plugin directory has unsafe metadata")
    for temporary in stale_temporaries:
        try:
            handle.rm(temporary)
        except Exception as error:
            raise Refused("interrupted managed asset staging could not be removed safely") from error

    for path, (original_info, current_digest, new_content, new_digest, temporary) in observed.items():
        if current_digest == new_digest:
            continue
        if _guestfs_file_exists(handle, temporary):
            raise Refused("managed launcher temporary path appeared after preflight")
        try:
            handle.write(temporary, new_content)
            temporary_info = _guestfs_stat(handle, temporary)
            _guestfs_read_regular_file(
                handle, temporary, temporary_info, expected_mode=0o600,
                max_bytes=_profile_guest_asset_max_bytes(path))
            handle.chown(0, 0, temporary)
            handle.chmod(PROFILE_UPDATABLE_GUEST_ASSETS[path], temporary)
            temporary_info = _guestfs_stat(handle, temporary)
            staged = _guestfs_read_regular_file(
                handle, temporary, temporary_info,
                expected_mode=PROFILE_UPDATABLE_GUEST_ASSETS[path],
                max_bytes=_profile_guest_asset_max_bytes(path))
            if staged != new_content:
                raise Refused("temporary asset content failed exact verification")

            current_exists = _guestfs_file_exists(handle, path)
            if original_info is None:
                if current_exists:
                    raise Refused("new managed asset appeared after complete preflight")
            else:
                current_info = _guestfs_stat(handle, path)
                current = _guestfs_read_regular_file(
                    handle, path, current_info,
                    expected_mode=PROFILE_UPDATABLE_GUEST_ASSETS[path],
                    max_bytes=_profile_guest_asset_max_bytes(path))
                if ((current_info["st_dev"], current_info["st_ino"])
                        != (original_info.get("st_dev"), original_info["st_ino"])
                        or hashlib.sha256(current).hexdigest() != current_digest):
                    raise Refused("managed asset changed after complete preflight")
            handle.rename(temporary, path)
        except Refused:
            raise
        except Exception as error:
            raise Refused("managed guest asset replacement failed safely") from error

    for path, (_info, _current_digest, _content, new_digest, _temporary) in observed.items():
        info = _guestfs_stat(handle, path)
        content = _guestfs_read_regular_file(
            handle, path, info, expected_mode=PROFILE_UPDATABLE_GUEST_ASSETS[path],
            max_bytes=_profile_guest_asset_max_bytes(path))
        if hashlib.sha256(content).hexdigest() != new_digest:
            raise Refused("target managed asset bytes failed post-update verification")


def _guestfs_replace_profile_mcp_settings(handle, payload: bytes) -> None:
    """Atomically replace the one root-owned, owner-controlled profile setting."""
    policy = _mcp_settings_policy()
    decoded = policy.decode_settings(payload)
    if policy.encode_settings(
            enabled=decoded["enabled"],
            ticket_store=decoded.get("ticket_store")) != payload:
        raise Refused("native MCP settings payload is not canonical")

    path = policy.GUEST_SETTINGS_PATH
    directory = str(pathlib.PurePosixPath(path).parent)
    temporary = path + ".lm-profile-mcp-update"
    directory_info = _guestfs_stat(handle, directory)
    if (not stat.S_ISDIR(directory_info["st_mode"])
            or (directory_info["st_uid"], directory_info["st_gid"]) != (0, 0)
            or stat.S_IMODE(directory_info["st_mode"]) != 0o755):
        raise Refused("native MCP settings directory has unsafe metadata")

    original_info = None
    if _guestfs_file_exists(handle, path):
        original_info = _guestfs_stat(handle, path)
        _guestfs_read_regular_file(
            handle, path, original_info, expected_mode=0o644,
            max_bytes=policy.MAX_SETTINGS_BYTES)

    if _guestfs_file_exists(handle, temporary):
        temporary_info = _guestfs_stat(handle, temporary)
        if (not stat.S_ISREG(temporary_info["st_mode"])
                or temporary_info["st_nlink"] != 1
                or (temporary_info["st_uid"], temporary_info["st_gid"]) != (0, 0)
                or stat.S_IMODE(temporary_info["st_mode"]) not in (0o600, 0o644)
                or temporary_info["st_size"] > policy.MAX_SETTINGS_BYTES):
            raise Refused("native MCP settings recovery temporary has unsafe metadata")
        try:
            handle.rm(temporary)
        except Exception as error:
            raise Refused("native MCP settings recovery temporary could not be removed") from error

    try:
        handle.write(temporary, payload)
        staged_info = _guestfs_stat(handle, temporary)
        _guestfs_read_regular_file(
            handle, temporary, staged_info, expected_mode=0o600,
            max_bytes=policy.MAX_SETTINGS_BYTES)
        handle.chown(0, 0, temporary)
        handle.chmod(0o644, temporary)
        staged = _guestfs_read_regular_file(
            handle, temporary, _guestfs_stat(handle, temporary),
            expected_mode=0o644, max_bytes=policy.MAX_SETTINGS_BYTES)
        if staged != payload:
            raise Refused("staged native MCP settings failed exact verification")

        if original_info is None:
            if _guestfs_file_exists(handle, path):
                raise Refused("native MCP settings appeared after configuration preflight")
        else:
            current_info = _guestfs_stat(handle, path)
            if ((current_info["st_dev"], current_info["st_ino"])
                    != (original_info["st_dev"], original_info["st_ino"])):
                raise Refused("native MCP settings changed before atomic replacement")
        handle.rename(temporary, path)
    except Refused:
        raise
    except Exception as error:
        raise Refused("native MCP settings replacement failed safely") from error

    final_info = _guestfs_stat(handle, path)
    final_payload = _guestfs_read_regular_file(
        handle, path, final_info, expected_mode=0o644,
        max_bytes=policy.MAX_SETTINGS_BYTES)
    if final_payload != payload:
        raise Refused("native MCP settings failed exact post-write verification")


def _guestfs_mount_managed_launcher_files(handle) -> None:
    roots = handle.inspect_os()
    if not isinstance(roots, (list, tuple)) or len(roots) != 1:
        raise Refused("profile disk does not contain one supported Linux guest root")
    root_device = roots[0]
    if (not isinstance(root_device, str)
            or handle.inspect_get_type(root_device) != "linux"):
        raise Refused("profile disk does not contain one supported Linux guest root")
    mountpoints = handle.inspect_get_mountpoints(root_device)
    if type(mountpoints) is not dict or mountpoints.get("/") != root_device:
        raise Refused("profile guest root mountpoint could not be verified")
    needed = {
        "/", "/etc", "/etc/profile.d", "/usr", "/usr/local",
        "/usr/local/bin", "/usr/local/libexec", "/etc/opencode",
        "/etc/opencode/plugins", "/etc/opencode/plugins/little-mester-logo",
    }
    selected = []
    for mountpoint, device in mountpoints.items():
        if mountpoint not in needed:
            continue
        if (not isinstance(device, str)
                or re.fullmatch(r"/dev/[A-Za-z0-9_.!:+/-]{1,255}", device) is None
                or any(part == ".." for part in device.split("/"))):
            raise Refused("profile guest has an unsafe managed-launcher filesystem mapping")
        selected.append((mountpoint, device))
    if not any(mountpoint == "/" for mountpoint, _device in selected):
        raise Refused("profile guest root filesystem is unavailable")
    for mountpoint, device in sorted(selected, key=lambda item: len(item[0])):
        try:
            handle.mount(device, mountpoint)
        except Exception as error:
            raise Refused("managed asset filesystem could not be mounted safely") from error


def _profile_update_pending_path(instance) -> pathlib.Path:
    return pathlib.Path(instance.vm_state) / "managed-component-update.json"


def _profile_update_is_pending(instance) -> bool:
    if not hasattr(instance, "vm_state"):
        return False
    path = _profile_update_pending_path(instance)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError as error:
        raise Refused("profile managed-component startup gate is unavailable") from error
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != 0 or info.st_gid != 0
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
            or not 1 <= info.st_size <= 16 * 1024):
        raise Refused("profile managed-component startup gate is unsafe")
    return True


def _profile_update_is_pending_for_vm_service(instance) -> bool:
    """Inspect the root-owned gate through the owner of its private state dir.

    The named VM unit uses ExecStart=! so this helper runs as root, while the
    unit's CapabilityBoundingSet intentionally omits CAP_DAC_OVERRIDE. Its
    managed-update gate lives under the VM account's 0700 state directory, so
    root EUID alone cannot traverse that directory. The unit retains
    CAP_SETUID; briefly use the trusted VM service UID for this metadata-only
    lstat, then restore root before any further service work. The caller holds
    the shared profile code lock, so an update cannot alter the gate during the
    check. Gate owner/mode checks remain unchanged and the gate content is
    never opened here.
    """
    original_uid = os.geteuid()
    service_uid = getattr(instance, "vm_uid", None)
    if original_uid != 0:
        raise Refused("profile managed-component startup gate check requires root")
    if type(service_uid) is not int or service_uid <= 0:
        raise Refused("profile managed-component startup gate service identity is invalid")
    changed_uid = False
    try:
        os.seteuid(service_uid)
        changed_uid = True
        return _profile_update_is_pending(instance)
    except OSError as error:
        raise Refused("profile managed-component startup gate is unavailable") from error
    finally:
        if changed_uid:
            try:
                os.seteuid(original_uid)
            except OSError as error:
                raise Refused(
                    "profile managed-component startup gate identity could not be restored") from error


def _read_profile_update_pending(instance) -> dict | None:
    path = _profile_update_pending_path(instance)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise Refused("profile managed-component recovery record is unavailable") from error
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink not in (1, 2)
                or not 1 <= info.st_size <= 16 * 1024):
            raise Refused("profile managed-component recovery record is unsafe")
        payload = bytearray()
        while block := os.read(fd, min(4096, 16 * 1024 + 1 - len(payload))):
            payload.extend(block)
            if len(payload) > 16 * 1024:
                raise Refused("profile managed-component recovery record exceeds its bound")
        if len(payload) != info.st_size:
            raise Refused("profile managed-component recovery record changed while read")
    finally:
        os.close(fd)
    if info.st_nlink == 2:
        temporary = path.with_name(path.name + ".pending")
        try:
            sibling = os.lstat(temporary)
        except OSError as error:
            raise Refused("profile managed-component recovery link is inconsistent") from error
        if ((sibling.st_dev, sibling.st_ino) != (info.st_dev, info.st_ino)
                or not stat.S_ISREG(sibling.st_mode) or sibling.st_uid != 0
                or sibling.st_gid != 0 or stat.S_IMODE(sibling.st_mode) != 0o600
                or sibling.st_nlink != 2):
            raise Refused("profile managed-component recovery link is unsafe")
        try:
            os.unlink(temporary)
            _fsync_directory(path.parent)
        except OSError as error:
            raise Refused("profile managed-component recovery link could not be finalized") from error
    try:
        record = json.loads(payload)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise Refused("profile managed-component recovery record is malformed") from error
    fields = {"schema_version", "transaction_id", "profile", "disk_device", "disk_inode",
              "source_runtime_sha", "source_manifest_sha256", "target_runtime_sha",
              "target_manifest_sha256", "source_component_version", "target_component_version",
              "target_contract_sha256", "artifact_integrities"}
    if (type(record) is not dict or set(record) != fields
            or record.get("schema_version") != 1
            or not isinstance(record.get("transaction_id"), str)
            or re.fullmatch(r"[0-9a-f]{32}", record["transaction_id"]) is None
            or record.get("profile") != instance.name
            or type(record.get("disk_device")) is not int or record["disk_device"] <= 0
            or type(record.get("disk_inode")) is not int or record["disk_inode"] <= 0
            or any(not isinstance(record.get(field), str)
                   or re.fullmatch(r"[0-9a-f]{40}", record[field]) is None
                   for field in ("source_runtime_sha", "target_runtime_sha"))
            or any(not isinstance(record.get(field), str)
                   or re.fullmatch(r"[0-9a-f]{64}", record[field]) is None
                   for field in ("source_manifest_sha256", "target_manifest_sha256",
                                 "target_contract_sha256"))
            or any(not isinstance(record.get(field), str)
                   or re.fullmatch(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)",
                                   record[field]) is None
                   for field in ("source_component_version", "target_component_version"))
            or not isinstance(record.get("artifact_integrities"), list)
            or not 1 <= len(record["artifact_integrities"]) <= 8
            or any(not isinstance(value, str)
                   or re.fullmatch(r"sha512-[A-Za-z0-9+/]{86}==", value) is None
                   for value in record["artifact_integrities"])):
        raise Refused("profile managed-component recovery record has an invalid schema")
    return record


def _write_profile_update_pending(instance, record: dict) -> None:
    path = _profile_update_pending_path(instance)
    _safe_root_dir(instance.vm_state, uid=instance.vm_uid, gid=instance.vm_gid, mode=0o700)
    temporary = path.with_name(path.name + ".pending")
    if os.path.lexists(temporary):
        info = os.lstat(temporary)
        if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or info.st_size > 16 * 1024):
            raise Refused("managed-component temporary recovery record has unsafe metadata")
        os.unlink(temporary)
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                     | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except OSError as error:
        raise Refused("profile managed-component startup gate could not be established") from error
    payload = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    try:
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short pending-update write")
            view = view[written:]
        os.fchown(fd, 0, 0)
        os.fchmod(fd, 0o600)
        os.fsync(fd)
        # The final pathname appears only after the complete record is durable.
        # link() gives O_EXCL-like publication without overwriting another gate.
        try:
            os.link(temporary, path, follow_symlinks=False)
        except FileExistsError:
            existing = _read_profile_update_pending(instance)
            if existing != record:
                raise Refused("a different managed-component update is already pending")
        os.unlink(temporary)
        _fsync_directory(path.parent)
    except OSError as error:
        try:
            if os.path.lexists(temporary):
                os.unlink(temporary)
        except OSError:
            pass
        raise Refused("profile managed-component startup gate could not be made durable") from error
    except Refused:
        try:
            if os.path.lexists(temporary):
                os.unlink(temporary)
        except OSError:
            pass
        raise
    finally:
        os.close(fd)


def _clear_profile_update_pending(instance, expected: dict) -> None:
    path = _profile_update_pending_path(instance)
    current = _read_profile_update_pending(instance)
    if current != expected:
        raise Refused("profile managed-component recovery record changed before finalization")
    try:
        parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY
                            | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            before = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_gid != 0
                    or stat.S_IMODE(before.st_mode) != 0o600 or before.st_nlink != 1):
                raise Refused("profile managed-component gate changed before removal")
            os.unlink(path.name, dir_fd=parent_fd)
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
    except Refused:
        raise
    except OSError as error:
        raise Refused("profile managed-component gate could not be durably cleared") from error


def _guestfs_component_package(handle, path: str, expected_name: str,
                               allowed_versions: set[str]) -> dict:
    info = _guestfs_stat(handle, path)
    payload = _guestfs_read_regular_file(
        handle, path, info, expected_mode=0o644, max_bytes=64 * 1024)
    try:
        value = json.loads(payload)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise Refused("managed OpenCode package metadata is malformed") from error
    if (type(value) is not dict or value.get("name") != expected_name
            or value.get("version") not in allowed_versions):
        raise Refused("managed OpenCode package identity is not a recognized transition source")
    return value


def _guestfs_component_directories(handle) -> None:
    required = (
        "/usr",
        "/usr/local",
        "/usr/local/lib",
        "/usr/local/lib/node_modules",
        "/usr/local/lib/node_modules/@opencode",
        "/usr/local/lib/node_modules/@opencode/cli",
        "/usr/local/lib/node_modules/@opencode/cli/bin",
        "/usr/local/lib/node_modules/@opencode/cli-linux-x64",
        "/usr/local/lib/node_modules/@opencode/cli-linux-x64/bin",
        "/usr/local/lib/node_modules/@opencode/cli-linux-x64-baseline",
        "/usr/local/lib/node_modules/@opencode/cli-linux-x64-baseline/bin",
        "/usr/local/bin",
    )
    for path in required:
        if not _guestfs_file_exists(handle, path):
            try:
                handle.mkdir(path)
                handle.chown(0, 0, path)
                handle.chmod(0o755, path)
            except Exception as error:
                raise Refused("managed OpenCode package directory could not be created") from error
        info = _guestfs_stat(handle, path)
        if (not stat.S_ISDIR(info["st_mode"]) or (info["st_uid"], info["st_gid"]) != (0, 0)
                or info["st_mode"] & (stat.S_IWGRP | stat.S_IWOTH)):
            raise Refused(f"managed OpenCode package directory has unsafe metadata: {path}")
    aliases = ["/usr/local/bin/opencode"]
    try:
        has_opencode2 = bool(handle.exists("/usr/local/bin/opencode2"))
    except Exception as error:
        raise Refused("managed OpenCode secondary command alias could not be inspected") from error
    if has_opencode2:
        aliases.append("/usr/local/bin/opencode2")
    for alias in aliases:
        if not handle.is_symlink(alias):
            raise Refused("managed OpenCode command alias is missing or not a symlink")
        try:
            target = handle.readlink(alias)
        except Exception as error:
            raise Refused("managed OpenCode command alias cannot be verified") from error
        if target != "../lib/node_modules/@opencode/cli/bin/opencode.exe":
            raise Refused("managed OpenCode command alias has an unsupported target")


def _guestfs_replace_small_component_file(handle, path: str, payload: bytes,
                                          expected_mode: int) -> None:
    temporary = path + ".lm-managed-update"
    if _guestfs_file_exists(handle, temporary):
        info = _guestfs_stat(handle, temporary)
        if (not stat.S_ISREG(info["st_mode"]) or info["st_uid"] != 0
                or info["st_gid"] != 0 or stat.S_IMODE(info["st_mode"]) not in (0o600, expected_mode)
                or info["st_size"] > 64 * 1024):
            raise Refused("managed OpenCode recovery temporary has unsafe metadata")
        handle.rm(temporary)
    try:
        handle.write(temporary, payload)
        info = _guestfs_stat(handle, temporary)
        if (not stat.S_ISREG(info["st_mode"]) or info["st_uid"] != 0
                or info["st_gid"] != 0 or info["st_size"] != len(payload)):
            raise Refused("staged OpenCode package metadata is unsafe")
        handle.chown(0, 0, temporary)
        handle.chmod(expected_mode, temporary)
        actual = _guestfs_read_regular_file(
            handle, temporary, _guestfs_stat(handle, temporary),
            expected_mode=expected_mode, max_bytes=64 * 1024)
        if actual != payload:
            raise Refused("staged OpenCode package metadata failed exact verification")
        handle.rename(temporary, path)
    except Refused:
        raise
    except Exception as error:
        raise Refused("managed OpenCode package metadata replacement failed") from error


def _guestfs_replace_component_binary(handle, source: pathlib.Path, path: str,
                                      expected_size: int, expected_sha256: str) -> None:
    temporary = path + ".lm-managed-update"
    if _guestfs_file_exists(handle, temporary):
        info = _guestfs_stat(handle, temporary)
        if (not stat.S_ISREG(info["st_mode"]) or info["st_uid"] != 0
                or info["st_gid"] != 0 or info["st_nlink"] not in (1, 2)
                or stat.S_IMODE(info["st_mode"]) not in (0o600, 0o755)):
            raise Refused("managed OpenCode binary recovery temporary has unsafe metadata")
        handle.rm(temporary)
    try:
        handle.upload(str(source), temporary)
        info = _guestfs_stat(handle, temporary)
        if (not stat.S_ISREG(info["st_mode"]) or info["st_uid"] != 0
                or info["st_gid"] != 0 or info["st_size"] != expected_size):
            raise Refused("staged OpenCode binary has unsafe metadata")
        handle.chown(0, 0, temporary)
        handle.chmod(0o755, temporary)
        if handle.checksum("sha256", temporary) != expected_sha256:
            raise Refused("staged OpenCode binary failed exact digest verification")
        if _guestfs_file_exists(handle, path):
            old_info = _guestfs_stat(handle, path)
            if (not stat.S_ISREG(old_info["st_mode"]) or old_info["st_uid"] != 0
                    or old_info["st_gid"] != 0 or old_info["st_nlink"] not in (1, 2, 3)
                    or stat.S_IMODE(old_info["st_mode"]) != 0o755
                    or old_info["st_size"] > 512 * 1024 * 1024):
                raise Refused("installed OpenCode binary has unsafe metadata")
        handle.rename(temporary, path)
    except Refused:
        raise
    except Exception as error:
        raise Refused("managed OpenCode binary replacement failed") from error


def _materialize_opencode_component(handle, target: dict, members: dict,
                                    source_version: str) -> None:
    package_root = "/usr/local/lib/node_modules/@opencode"
    cli_root = package_root + "/cli"
    regular_root = package_root + "/cli-linux-x64"
    baseline_root = package_root + "/cli-linux-x64-baseline"
    _guestfs_component_directories(handle)
    _guestfs_component_package(
        handle, cli_root + "/package.json", "@opencode/cli",
        {source_version, target["version"]})
    # Existing optional package directories may be absent on older npm builds.
    for root, package_name in ((regular_root, "@opencode/cli-linux-x64"),
                               (baseline_root, "@opencode/cli-linux-x64-baseline")):
        metadata = root + "/package.json"
        if _guestfs_file_exists(handle, metadata):
            _guestfs_component_package(
                handle, metadata, package_name, {source_version, target["version"]})

    package_json = members["cli-package:package.json"]["path"].read_bytes()
    postinstall = members["cli-package:postinstall.mjs"]["path"].read_bytes()
    regular_json = members["linux-x64-package:package.json"]["path"].read_bytes()
    baseline_json = members["linux-x64-baseline-package:package.json"]["path"].read_bytes()
    _guestfs_replace_small_component_file(handle, cli_root + "/package.json",
                                          package_json, 0o644)
    _guestfs_replace_small_component_file(handle, cli_root + "/postinstall.mjs",
                                          postinstall, 0o644)
    _guestfs_replace_small_component_file(handle, regular_root + "/package.json",
                                          regular_json, 0o644)
    _guestfs_replace_small_component_file(handle, baseline_root + "/package.json",
                                          baseline_json, 0o644)
    regular = members["linux-x64-package:opencode"]
    baseline = members["linux-x64-baseline-package:opencode"]
    _guestfs_replace_component_binary(
        handle, regular["path"], regular_root + "/bin/opencode",
        regular["length"], regular["sha256"])
    _guestfs_replace_component_binary(
        handle, baseline["path"], baseline_root + "/bin/opencode",
        baseline["length"], baseline["sha256"])

    executable = cli_root + "/bin/opencode.exe"
    temporary = executable + ".lm-managed-update"
    if _guestfs_file_exists(handle, temporary):
        info = _guestfs_stat(handle, temporary)
        if (not stat.S_ISREG(info["st_mode"]) or info["st_uid"] != 0
                or info["st_gid"] != 0 or info["st_nlink"] not in (1, 2)
                or stat.S_IMODE(info["st_mode"]) not in (0o600, 0o755)):
            raise Refused("managed OpenCode command recovery temporary is unsafe")
        handle.rm(temporary)
    if _guestfs_file_exists(handle, executable):
        info = _guestfs_stat(handle, executable)
        if (not stat.S_ISREG(info["st_mode"]) or info["st_uid"] != 0
                or info["st_gid"] != 0 or info["st_nlink"] not in (1, 2, 3)
                or stat.S_IMODE(info["st_mode"]) != 0o755
                or info["st_size"] > 512 * 1024 * 1024):
            raise Refused("installed OpenCode command binary has unsafe metadata")
        handle.rm(executable)
    try:
        handle.ln(baseline_root + "/bin/opencode", temporary)
        handle.rename(temporary, executable)
    except Exception as error:
        raise Refused("OpenCode executable hardlink could not be installed safely") from error

    for path, expected_name in (
            (cli_root + "/package.json", "@opencode/cli"),
            (regular_root + "/package.json", "@opencode/cli-linux-x64"),
            (baseline_root + "/package.json", "@opencode/cli-linux-x64-baseline")):
        _guestfs_component_package(handle, path, expected_name, {target["version"]})
    for path, expected, expected_size in (
            (regular_root + "/bin/opencode", regular["sha256"], regular["length"]),
            (baseline_root + "/bin/opencode", baseline["sha256"], baseline["length"]),
            (executable, baseline["sha256"], baseline["length"])):
        info = _guestfs_stat(handle, path)
        if (not stat.S_ISREG(info["st_mode"]) or info["st_uid"] != 0
                or info["st_gid"] != 0 or stat.S_IMODE(info["st_mode"]) != 0o755
                or info["st_size"] != expected_size
                or handle.checksum("sha256", path) != expected):
            raise Refused("target OpenCode package binary failed complete verification")
    regular_info = _guestfs_stat(handle, regular_root + "/bin/opencode")
    baseline_info = _guestfs_stat(handle, baseline_root + "/bin/opencode")
    executable_info = _guestfs_stat(handle, executable)
    if ((baseline_info["st_dev"], baseline_info["st_ino"])
            != (executable_info["st_dev"], executable_info["st_ino"])
            or baseline_info["st_nlink"] != 2 or executable_info["st_nlink"] != 2
            or regular_info["st_nlink"] != 1):
        raise Refused("OpenCode package hardlink layout differs from the verified install layout")


def _guestfs_component_space_preflight(handle, members: dict) -> None:
    try:
        values = handle.statvfs("/")
    except Exception as error:
        raise Refused("guest free space could not be verified before managed update") from error
    # libguestfs' guestfs_statvfs fields are named `bavail` and `frsize`.
    # Do not use the host os.statvfs `f_` names here: Python's
    # python_return_dict=True binding preserves the guestfs struct names.
    if (type(values) is not dict
            or any(type(values.get(key)) is not int
                   for key in ("bavail", "frsize"))
            or values["bavail"] < 0 or values["frsize"] <= 0):
        raise Refused("guest filesystem capacity metadata is invalid")
    largest = max(row["length"] for key, row in members.items() if key.endswith(":opencode"))
    required = largest + 128 * 1024 * 1024
    available = values["bavail"] * values["frsize"]
    if available < required:
        raise Refused("guest lacks the fixed recovery reserve for the OpenCode package update")


def _guestfs_clear_component_temporaries(handle) -> None:
    paths = (
        "/usr/local/lib/node_modules/@opencode/cli/package.json.lm-managed-update",
        "/usr/local/lib/node_modules/@opencode/cli/postinstall.mjs.lm-managed-update",
        "/usr/local/lib/node_modules/@opencode/cli/bin/opencode.exe.lm-managed-update",
        "/usr/local/lib/node_modules/@opencode/cli-linux-x64/package.json.lm-managed-update",
        "/usr/local/lib/node_modules/@opencode/cli-linux-x64/bin/opencode.lm-managed-update",
        "/usr/local/lib/node_modules/@opencode/cli-linux-x64-baseline/package.json.lm-managed-update",
        "/usr/local/lib/node_modules/@opencode/cli-linux-x64-baseline/bin/opencode.lm-managed-update",
    )
    for path in paths:
        if not _guestfs_file_exists(handle, path):
            continue
        parent = pathlib.PurePosixPath(path).parent
        while str(parent) not in (".", "/"):
            parent_info = _guestfs_stat(handle, str(parent))
            if (not stat.S_ISDIR(parent_info["st_mode"])
                    or (parent_info["st_uid"], parent_info["st_gid"]) != (0, 0)
                    or parent_info["st_mode"] & (stat.S_IWGRP | stat.S_IWOTH)):
                raise Refused("managed OpenCode temporary ancestor has unsafe metadata")
            parent = parent.parent
        info = _guestfs_stat(handle, path)
        if (not stat.S_ISREG(info["st_mode"]) or info["st_uid"] != 0
                or info["st_gid"] != 0 or info["st_nlink"] not in (1, 2)
                or stat.S_IMODE(info["st_mode"]) not in (0o600, 0o644, 0o755)
                or not 0 <= info["st_size"] <= 512 * 1024 * 1024):
            raise Refused("managed OpenCode interrupted temporary has unsafe metadata")
        try:
            handle.rm(path)
        except Exception as error:
            raise Refused("managed OpenCode interrupted temporary could not be reclaimed") from error


def _profile_guest_launcher_update(instance, mapping: dict,
                                   old_manifest_sha256: str,
                                   runtime_sha: str,
                                   new_manifest_sha256: str, *,
                                   source_runtime_sha: str | None = None,
                                   component_target: dict | None = None,
                                   component_files: dict | None = None,
                                   source_component_version: str | None = None,
                                   mcp_settings_payload: bytes | None = None,
                                   before_mutation=None) -> None:
    """Replace only bounded managed guest assets inside the stopped disk."""
    if source_runtime_sha is None:
        source_runtime_sha = instance.runtime_sha
    old_contract = _runtime_guest_launcher_assets(
        instance, source_runtime_sha, old_manifest_sha256)
    new_contract = _runtime_guest_launcher_assets(
        instance, runtime_sha, new_manifest_sha256)
    writable_paths = set(PROFILE_UPDATABLE_GUEST_ASSETS)
    old_out_of_scope = {path: asset for path, asset in old_contract.items()
                        if path not in writable_paths}
    new_out_of_scope = {path: asset for path, asset in new_contract.items()
                        if path not in writable_paths}
    if old_out_of_scope != new_out_of_scope:
        raise Refused(
            "runtime update changes managed guest assets outside the supported writable scope")
    old_assets = _runtime_guest_launcher_payloads(
        old_contract, allow_missing_paths=PROFILE_OPTIONAL_OLD_GUEST_ASSETS)
    new_assets = _runtime_guest_launcher_payloads(new_contract)
    version_asset = new_assets.get("/usr/local/libexec/opencode-version.py")
    if version_asset is None:
        raise Refused("target runtime omits its protected OpenCode version policy")
    target_component = _managed_component_contract_from_version_asset(version_asset)
    source_instance = (instance if getattr(instance, "runtime_sha", source_runtime_sha)
                       == source_runtime_sha
                       else dataclasses.replace(instance, runtime_sha=source_runtime_sha))
    with _provision(source_instance, expected_manifest_sha256=old_manifest_sha256,
                    base_sha256=mapping["base"]["source_sha256"]) as provision:
        policy = _load_module(
            f"profile_control_executable_policy_{source_runtime_sha}",
            _lib_path("executable-policy.py", source_instance))
        try:
            qemu_img = str(policy.validate_executable("/usr/bin/qemu-img"))
        except (OSError, ValueError) as error:
            raise Refused(
                "safe offline guest launcher update requires protected qemu-img") from error

        # The disk pathname is derived from the protected profile mapping. Its
        # root-owned profile ancestors, service-owned 0700 VM directory, and
        # stopped/empty service cgroup are the supported trust boundary: the
        # guest and profile owner cannot replace this pathname during update.
        # The historical parent may be owned by lm-vm at 0750, which is
        # accepted by _check_protected_ancestry but grants no directory write.
        _check_protected_ancestry(instance.state_root)
        _safe_root_dir(instance.state_root, mode=0o711)
        _safe_root_dir(instance.vm_state, uid=instance.vm_uid,
                       gid=instance.vm_gid, mode=0o700)

        disk_path = instance.disk
        try:
            path_info = os.lstat(disk_path)
            disk_fd = os.open(disk_path, os.O_RDWR | os.O_NOFOLLOW
                              | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError as error:
            raise Refused("profile disk is unavailable for managed guest launcher update") from error
        try:
            disk_info = os.fstat(disk_fd)
            if (not stat.S_ISREG(disk_info.st_mode) or disk_info.st_nlink != 1
                    or disk_info.st_uid != instance.vm_uid
                    or disk_info.st_gid != instance.vm_gid
                    or stat.S_IMODE(disk_info.st_mode) != 0o600
                    or (disk_info.st_dev, disk_info.st_ino)
                    != (path_info.st_dev, path_info.st_ino)):
                raise Refused("profile disk identity is unsafe before managed guest update")

            def verify_overlay() -> None:
                try:
                    current = os.stat(disk_path, follow_symlinks=False)
                except OSError as error:
                    raise Refused(
                        "profile disk path changed during managed guest update") from error
                if (not stat.S_ISREG(current.st_mode) or current.st_nlink != 1
                        or current.st_uid != instance.vm_uid
                        or current.st_gid != instance.vm_gid
                        or stat.S_IMODE(current.st_mode) != 0o600
                        or (current.st_dev, current.st_ino)
                        != (disk_info.st_dev, disk_info.st_ino)):
                    raise Refused("profile disk identity changed during managed guest update")
                try:
                    result = subprocess.run(
                        [qemu_img, "info", "--output=json", "-f", "qcow2",
                         str(disk_path)],
                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL, check=False, timeout=30)
                except (OSError, subprocess.SubprocessError) as error:
                    raise Refused("profile disk geometry could not be verified for update") from error
                if result.returncode != 0:
                    raise Refused("profile disk geometry could not be verified for update")
                try:
                    info = json.loads(result.stdout)
                    provision.validate_profile_overlay_info(
                        info, expected_base=str(instance.base_path))
                except (UnicodeError, json.JSONDecodeError, TypeError,
                        provision.Refused) as error:
                    raise Refused("profile disk backing contract is unsafe for guest update") from error

            verify_overlay()
            try:
                guestfs = importlib.import_module("guestfs")
            except (ImportError, OSError) as error:
                raise Refused(
                    "offline profile update requires Python libguestfs; run "
                    "./lab vm prepare-dependencies profile-update "
                    "(Ubuntu: python3-guestfs; Arch/CachyOS: python-libguestfs)") from error
            try:
                verify_overlay()
                handle = guestfs.GuestFS(python_return_dict=True, environment=False)
                try:
                    handle.set_backend("direct")
                    handle.set_network(False)
                    handle.add_drive_opts(
                        str(disk_path), format="qcow2", readonly=0)
                    handle.launch()
                    handle.umask(0o077)
                    _guestfs_mount_managed_launcher_files(handle)
                    package_path = "/usr/local/lib/node_modules/@opencode/cli/package.json"
                    package_info = _guestfs_stat(handle, package_path)
                    package_bytes = _guestfs_read_regular_file(
                        handle, package_path, package_info,
                        expected_mode=0o644, max_bytes=64 * 1024)
                    try:
                        package = json.loads(package_bytes)
                    except (UnicodeError, json.JSONDecodeError) as error:
                        raise Refused(
                            "profile OpenCode package metadata is invalid; runtime pin was not changed"
                        ) from error
                    if component_target is None:
                        if (type(package) is not dict
                                or package.get("name") != target_component["package_name"]
                                or package.get("version") != target_component["version"]):
                            raise Refused(
                                "profile runtime update refuses an OpenCode package migration; "
                                "installed package does not match the target runtime version; "
                                "verified package artifacts are required")
                    else:
                        plan = _managed_component_transition(package, target_component)
                        if component_target != target_component:
                            raise Refused("managed-component target changed after artifact verification")
                        if component_files is None:
                            raise Refused("verified managed-component artifacts are unavailable")
                        if (plan["source_version"] not in target_component["accepted_source_versions"]
                                or plan["target_version"] != target_component["version"]):
                            raise Refused("managed-component transition is not recognized")
                    _verify_profile_guest_out_of_scope_assets(handle, new_contract)
                    if component_target is not None:
                        target_contract = target_component
                        verified_files = component_files
                        if target_contract is None or verified_files is None:
                            raise Refused("verified managed-component artifacts are unavailable")
                        _sync_profile_guest_launchers(
                            handle, old_assets, new_assets, apply=False)
                        if before_mutation is not None:
                            before_mutation(package["version"], disk_info)
                        _guestfs_clear_component_temporaries(handle)
                        _guestfs_component_space_preflight(handle, verified_files)
                        _materialize_opencode_component(
                            handle, target_contract, verified_files,
                            source_component_version or package["version"])
                    elif before_mutation is not None:
                        before_mutation(package["version"], disk_info)
                    _sync_profile_guest_launchers(handle, old_assets, new_assets)
                    if mcp_settings_payload is not None:
                        _guestfs_replace_profile_mcp_settings(
                            handle, mcp_settings_payload)
                    handle.sync()
                    handle.umount_all()
                    handle.shutdown()
                finally:
                    handle.close()
            except Refused:
                raise
            except Exception as error:
                raise Refused(
                    "offline managed guest launcher update failed; profile pin was not changed; "
                    "keep the profile stopped and retry the same update. If host "
                    "libguestfs/appliance prerequisites are missing, run "
                    "./lab vm prepare-dependencies profile-update") from error
            verify_overlay()
        finally:
            os.close(disk_fd)


def _update_profile_runtime(name: str, runtime_sha: str, caller_uid: int, *,
                            managed_artifacts: list[pathlib.Path] | None = None) -> None:
    """Apply verified managed components and publish the target pin last."""
    if re.fullmatch(r"[0-9a-f]{40}", runtime_sha) is None:
        raise Refused("profile runtime update requires a complete lowercase commit SHA")
    core = _core()
    try:
        mapping, instance = core.load_mapping(
            name, expected_owner_uid=caller_uid, require_ready=False)
    except (core.Refused, OSError) as error:
        raise Refused("profile metadata is unavailable or invalid before runtime update") from error
    if mapping["state"] not in ("ready", "unprovisioned"):
        raise Refused("profile runtime update refuses an incomplete lifecycle transaction")
    new_manifest = None
    if (mapping["runtime"]["runtime_api"] not in SUPPORTED_PROFILE_RUNTIME_APIS
            or mapping["runtime"]["helper_api"] != PROFILE_CONTROL_API):
        raise Refused("profile metadata does not match the fixed runtime compatibility contract")

    pending = (_read_profile_update_pending(instance)
               if hasattr(instance, "vm_state") else None)
    if pending is not None and managed_artifacts is None:
        raise Refused("pending managed-component update requires its verified artifact stream")
    current_sha = mapping["runtime"]["sha"]
    if pending is not None:
        new_manifest = _runtime_manifest(runtime_sha)
        target_runtime_api = _runtime_manifest_api(runtime_sha)
        if (pending["target_runtime_sha"] != runtime_sha
                or pending["target_manifest_sha256"] != new_manifest
                or current_sha not in (pending["source_runtime_sha"], runtime_sha)):
            raise Refused("a different or inconsistent managed-component update is pending")
        source_sha = pending["source_runtime_sha"]
        old_manifest = pending["source_manifest_sha256"]
        if _runtime_manifest(source_sha) != old_manifest:
            raise Refused("pending update source runtime manifest changed")
    else:
        source_sha = current_sha
        old_manifest = _runtime_manifest(source_sha)
        if old_manifest != mapping["runtime"]["manifest_sha256"]:
            raise Refused("profile's currently pinned runtime manifest changed; refusing update")
        new_manifest = _runtime_manifest(runtime_sha)
        target_runtime_api = _runtime_manifest_api(runtime_sha)
    current_runtime_api = _runtime_manifest_api(current_sha)
    if current_runtime_api != mapping["runtime"]["runtime_api"]:
        raise Refused("profile runtime API does not match its exact pinned runtime manifest")
    if (_guest_local_workspace(mapping)
            and not _runtime_supports_guest_local(target_runtime_api)):
        raise Refused("guest-local profiles require a runtime with guest-local support")
    assert new_manifest is not None

    # The signed helper accepts runtime API 2 for host-assigned pins and API 3+
    # for guest-local pins. The target runtime's literal managed-component
    # contract remains authoritative for package identity and transitions.
    target_component = None
    component_files = None
    extraction_context = None
    if mapping["state"] == "ready" and managed_artifacts is not None:
        target_assets_contract = _runtime_guest_launcher_assets(
            instance, runtime_sha, new_manifest)
        version_asset = _runtime_guest_launcher_payloads(target_assets_contract).get(
            "/usr/local/libexec/opencode-version.py")
        target_component = _managed_component_contract_from_version_asset(version_asset)
        extraction_context = tempfile.TemporaryDirectory(prefix="lm-opencode-component-")
        component_files = _inspect_managed_component_artifacts(
            managed_artifacts, target_component, pathlib.Path(extraction_context.name))

    _require_profile_units_stopped(instance)
    mapping_path = MAPPING_ROOT / name / "profile.json"
    try:
        info = os.lstat(mapping_path)
    except OSError as error:
        raise Refused("profile mapping disappeared before runtime update") from error
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != 0 or info.st_gid != 0
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
        raise Refused("profile mapping has unsafe identity before runtime update")

    try:
        if mapping["state"] == "ready":
            pending_record: dict | None = pending
            transactional = managed_artifacts is not None

            def establish_gate(source_component_version: str, disk_info) -> None:
                nonlocal pending_record
                target_contract = target_component
                if target_contract is None:
                    raise Refused("managed-component target contract is unavailable")
                if pending_record is not None:
                    if ((pending_record["disk_device"], pending_record["disk_inode"])
                            != (disk_info.st_dev, disk_info.st_ino)):
                        raise Refused("pending update disk identity changed")
                    if (pending_record["target_contract_sha256"]
                            != hashlib.sha256(json.dumps(
                                target_contract, sort_keys=True,
                                separators=(",", ":")).encode("utf-8")).hexdigest()):
                        raise Refused("pending update target contract changed")
                    return
                contract_digest = hashlib.sha256(json.dumps(
                    target_contract, sort_keys=True, separators=(",", ":")
                ).encode("utf-8")).hexdigest()
                pending_record = {
                    "schema_version": 1,
                    "transaction_id": uuid.uuid4().hex,
                    "profile": name,
                    "disk_device": disk_info.st_dev,
                    "disk_inode": disk_info.st_ino,
                    "source_runtime_sha": source_sha,
                    "source_manifest_sha256": old_manifest,
                    "target_runtime_sha": runtime_sha,
                    "target_manifest_sha256": new_manifest,
                    "source_component_version": source_component_version,
                    "target_component_version": target_contract["version"],
                    "target_contract_sha256": contract_digest,
                    "artifact_integrities": [row["integrity"]
                                              for row in target_contract["artifacts"]],
                }
                _write_profile_update_pending(instance, pending_record)

            try:
                _profile_guest_launcher_update(
                    instance, mapping, old_manifest, runtime_sha, new_manifest,
                    source_runtime_sha=source_sha,
                    component_target=(target_component if component_files is not None else None),
                    component_files=component_files,
                    source_component_version=(
                        pending["source_component_version"] if pending is not None else None),
                    before_mutation=(establish_gate if transactional else None))
            except BaseException:
                # The gate is deliberately retained once durable: same-target
                # retry is the only operation allowed to finish or repair it.
                raise
            if transactional and pending_record is None:
                raise Refused("managed-component update did not establish its startup gate")

        if current_sha != runtime_sha:
            updated = json.loads(json.dumps(mapping))
            updated["runtime"]["sha"] = runtime_sha
            updated["runtime"]["manifest_sha256"] = new_manifest
            updated["runtime"]["runtime_api"] = target_runtime_api
            try:
                core.atomic_write_mapping(
                    mapping_path, updated,
                    expected_existing=(info.st_dev, info.st_ino))
            except (core.Refused, OSError) as error:
                if mapping["state"] == "ready":
                    raise Refused(
                        "managed components were verified but runtime pin publication failed; "
                        "startup remains blocked; retry the same update") from error
                raise Refused("profile runtime update could not be atomically committed") from error
        if mapping["state"] == "ready" and managed_artifacts is not None:
            assert pending_record is not None
            _clear_profile_update_pending(instance, pending_record)
        print(f"Updated profile {name} runtime {current_sha} -> {runtime_sha}; "
              "all managed components were verified before pin publication and user state was retained.")
    finally:
        if extraction_context is not None:
            extraction_context.cleanup()


def _owner_operation(operation: str, name: str | None, runtime_sha: str | None,
                     caller_uid: int, workspace_path: str | None = None,
                     repository: str | None = None, unsafe_recurse: bool = False,
                     reassign: bool = False,
                     expected_profile_identity: dict | None = None,
                     maintenance_lock_fd: int | None = None,
                     runtime_archive: bytes | None = None,
                     runtime_git_proof: bytes | None = None,
                      managed_artifacts: list[pathlib.Path] | None = None,
                      guest_command: list[str] | None = None,
                      command_timeout_seconds: int = 300,
                      mcp_enabled: bool | None = None,
                      ticket_store: str | None = None,
                      workspace_mode: str | None = None) -> int:
    if operation in ("profiles-list", "profiles-show") or name is None:
        return _owner_operation_unlocked(
            operation, name, runtime_sha, caller_uid, workspace_path, repository,
            unsafe_recurse, reassign,
            maintenance_lock_fd=maintenance_lock_fd,
            runtime_archive=runtime_archive,
            runtime_git_proof=runtime_git_proof,
            guest_command=guest_command,
            command_timeout_seconds=command_timeout_seconds,
            **({"expected_profile_identity": expected_profile_identity}
               if expected_profile_identity is not None else {}),
            mcp_enabled=mcp_enabled, ticket_store=ticket_store)
    _require_owner(caller_uid)
    if operation in ("ssh", "tui"):
        _profile_route_event(operation, "owner_authorized")
    policy = _core()._instance_policy()
    if (not isinstance(name, str) or not policy.PROFILE_NAME.fullmatch(name)
            or name in policy.RESERVED_NAMES):
        raise Refused("profile selector is outside its allowed grammar")
    if operation == "remove":
        code_lock_fd = _take_code_lock()
        try:
            return _owner_operation_unlocked(
                operation, name, runtime_sha, caller_uid, workspace_path,
                repository, unsafe_recurse, reassign,
                maintenance_lock_fd=maintenance_lock_fd,
                runtime_archive=runtime_archive,
                guest_command=guest_command,
                command_timeout_seconds=command_timeout_seconds,
                **({"expected_profile_identity": expected_profile_identity}
                   if expected_profile_identity is not None else {}))
        finally:
            os.close(code_lock_fd)
    if operation == "update":
        catalog_fd = _take_profile_catalog_lock(
            exclusive=True, operation="profile runtime update")
        profile_fd = None
        try:
            profile_fd = _take_profile_operation_lock(name)
            return _owner_operation_unlocked(
                operation, name, runtime_sha, caller_uid,
                maintenance_lock_fd=maintenance_lock_fd,
                catalog_lock_fd=catalog_fd,
                runtime_archive=runtime_archive,
                managed_artifacts=managed_artifacts)
        finally:
            if profile_fd is not None:
                os.close(profile_fd)
            os.close(catalog_fd)
    if operation == "install":
        # Install owns its catalog reservation and takes the profile lock only
        # after the catalog snapshot, preserving the global lock order.
        return _owner_operation_unlocked(
            operation, name, runtime_sha, caller_uid, workspace_path, repository,
            unsafe_recurse, reassign,
            maintenance_lock_fd=maintenance_lock_fd,
            runtime_archive=runtime_archive,
            guest_command=guest_command,
            command_timeout_seconds=command_timeout_seconds,
            mcp_enabled=mcp_enabled, ticket_store=ticket_store,
            **({"workspace_mode": workspace_mode} if workspace_mode is not None else {}))
    if operation == "up":
        catalog_fd = _take_profile_catalog_lock(
            exclusive=workspace_path is not None, operation="profile start snapshot")
        profile_fd = None
        try:
            profile_fd = _take_profile_operation_lock(name)
            return _owner_operation_unlocked(
                operation, name, runtime_sha, caller_uid, workspace_path,
                repository, unsafe_recurse, reassign, catalog_lock_fd=catalog_fd,
                maintenance_lock_fd=maintenance_lock_fd,
                runtime_archive=runtime_archive,
                guest_command=guest_command,
                command_timeout_seconds=command_timeout_seconds)
        finally:
            if profile_fd is not None:
                os.close(profile_fd)
            os.close(catalog_fd)
    if operation == "verify":
        readonly_catalog_fd = _take_existing_profile_catalog_lock()
        if readonly_catalog_fd is None:
            raise Refused("profile catalog is absent; verification made no changes")
        profile_fd = None
        try:
            profile_fd = _take_existing_profile_operation_lock(name)
            return _owner_operation_unlocked(
                operation, name, runtime_sha, caller_uid, workspace_path,
                repository, unsafe_recurse, reassign,
                catalog_lock_fd=readonly_catalog_fd,
                maintenance_lock_fd=maintenance_lock_fd,
                guest_command=guest_command,
                command_timeout_seconds=command_timeout_seconds)
        finally:
            if profile_fd is not None:
                os.close(profile_fd)
            os.close(readonly_catalog_fd)
    if operation == "down":
        catalog_fd = _take_existing_profile_catalog_lock(
            operation="profile shutdown terminal proof")
        if catalog_fd is None:
            raise Refused("profile catalog is absent; shutdown made no changes")
        profile_fd = None
        try:
            profile_fd = _take_existing_profile_operation_lock(name)
            return _owner_operation_unlocked(
                operation, name, runtime_sha, caller_uid, workspace_path, repository,
                unsafe_recurse, reassign,
                catalog_lock_fd=catalog_fd,
                maintenance_lock_fd=maintenance_lock_fd,
                guest_command=guest_command,
                command_timeout_seconds=command_timeout_seconds,
                **({"expected_profile_identity": expected_profile_identity}
                   if expected_profile_identity is not None else {}))
        finally:
            if profile_fd is not None:
                os.close(profile_fd)
            os.close(catalog_fd)
    # First install is serialized by its catalog reservation and install.lock.
    # Other profile operations share the directory-inode lifecycle lock.
    if operation in ("ssh", "tui"):
        _profile_route_event(operation, "profile_lock_wait")
    lock_fd = _take_profile_operation_lock(name)
    try:
        if operation in ("ssh", "tui"):
            _profile_route_event(operation, "profile_lock_acquired")
        return _owner_operation_unlocked(
            operation, name, runtime_sha, caller_uid, workspace_path, repository,
            unsafe_recurse, reassign,
            maintenance_lock_fd=maintenance_lock_fd,
            runtime_archive=runtime_archive,
            guest_command=guest_command,
            command_timeout_seconds=command_timeout_seconds,
            **({"expected_profile_identity": expected_profile_identity}
               if expected_profile_identity is not None else {}),
            mcp_enabled=mcp_enabled, ticket_store=ticket_store)
    finally:
        os.close(lock_fd)


def _read_request(input_fd: int = 0) -> dict:
    # Read the JSON envelope one byte at a time so a BufferedReader cannot
    # consume guest stdin that follows it on the same sudo pipe. For `exec`,
    # every byte after this newline is raw guest stdin, not command framing.
    data = bytearray()
    while len(data) <= MAX_REQUEST:
        try:
            block = os.read(input_fd, 1)
        except InterruptedError:
            continue
        if not block:
            break
        data.extend(block)
        if block == b"\n":
            break
    if len(data) > MAX_REQUEST:
        raise Refused("profile control request exceeds its fixed bound")
    if not data.endswith(b"\n"):
        raise Refused("profile control request is missing its line terminator")
    try:
        request = json.loads(data[:-1], object_pairs_hook=_reject_duplicate_pairs)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise Refused("profile control request is malformed JSON") from error
    fields = {"schema_version", "operation", "name", "runtime_sha", "proof_bytes", "payload_bytes",
              "workspace_path", "repository", "unsafe_recurse", "reassign",
              "guest_command", "command_timeout_seconds", "artifact_sizes",
              "mcp_enabled", "ticket_store", "workspace_mode",
              "expected_profile_identity"}
    if not isinstance(request, dict) or set(request) - fields:
        raise Refused("profile control request has unknown fields")
    if type(request.get("schema_version")) is not int or request["schema_version"] != 1:
        raise Refused("profile control request protocol version is unsupported")
    if request.get("operation") not in (
            "install", "update", "up", "down", "status", "verify", "ssh", "tui", "exec", "reset",
            "profiles-list", "profiles-show", "remove", "mcp", "runtime-inventory",
            "runtime-prune-dry-run", "runtime-prune", "runtime-install"):
        raise Refused("profile control operation is not allowlisted")
    if request["operation"] == "runtime-install":
        if set(request) != {"schema_version", "operation", "runtime_sha",
                            "proof_bytes", "payload_bytes"}:
            raise Refused("runtime installation request has an incomplete schema")
        runtime_sha = request["runtime_sha"]
        proof_size = request["proof_bytes"]
        payload_bytes = request["payload_bytes"]
        if (not isinstance(runtime_sha, str)
                or re.fullmatch(r"[0-9a-f]{40}", runtime_sha) is None
                or type(proof_size) is not int
                or not 1 <= proof_size <= MAX_RUNTIME_GIT_PROOF_BYTES
                or type(payload_bytes) is not int
                or not 1 <= payload_bytes <= MAX_RUNTIME_ARCHIVE_BYTES):
            raise Refused("runtime installation request has an invalid SHA or payload bound")

        def read_payload(size: int, description: str) -> bytes:
            payload = bytearray()
            while len(payload) < size:
                try:
                    block = os.read(input_fd, min(65536, size - len(payload)))
                except InterruptedError:
                    continue
                if not block:
                    raise Refused(f"profile runtime {description} stream is truncated")
                payload.extend(block)
            return bytes(payload)

        proof = read_payload(proof_size, "Git proof")
        archive = read_payload(payload_bytes, "archive")
        trailing_byte = b""
        while True:
            try:
                trailing_byte = os.read(input_fd, 1)
            except InterruptedError:
                continue
            break
        if trailing_byte:
            raise Refused("profile runtime stream contains trailing bytes")
        return {"operation": "runtime-install", "name": None,
                "runtime_sha": runtime_sha, "runtime_archive": archive,
                "runtime_git_proof": proof,
                "workspace_path": None, "repository": None,
                "unsafe_recurse": False, "reassign": False}
    if request["operation"] == "update":
        if set(request) != {"schema_version", "operation", "name", "runtime_sha",
                            "artifact_sizes"}:
            raise Refused("profile runtime update request has an incomplete artifact schema")
        name = request["name"]
        policy = _core()._instance_policy()
        if (not isinstance(name, str) or not policy.PROFILE_NAME.fullmatch(name)
                or name in policy.RESERVED_NAMES):
            raise Refused("profile selector is outside its fixed grammar")
        runtime_sha = request["runtime_sha"]
        sizes = request["artifact_sizes"]
        if (not isinstance(runtime_sha, str)
                or re.fullmatch(r"[0-9a-f]{40}", runtime_sha) is None
                or not isinstance(sizes, list) or not 1 <= len(sizes) <= 8
                or any(type(size) is not int or not 1 <= size <= 192 * 1024 * 1024
                       for size in sizes)
                or sum(sizes) > 512 * 1024 * 1024):
            raise Refused("profile runtime artifact stream has invalid bounds")
        staging_dir = pathlib.Path(tempfile.mkdtemp(
            prefix="lm-profile-component-", dir="/run"))
        paths: list[pathlib.Path] = []
        try:
            for index, size in enumerate(sizes):
                path = staging_dir / f"artifact-{index:02d}.tgz"
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
                remaining = size
                try:
                    while remaining:
                        try:
                            block = os.read(input_fd, min(1024 * 1024, remaining))
                        except InterruptedError:
                            continue
                        if not block:
                            raise Refused("profile managed-component stream is truncated")
                        view = memoryview(block)
                        while view:
                            written = os.write(fd, view)
                            if written <= 0:
                                raise Refused("profile managed-component staging write failed")
                            view = view[written:]
                        remaining -= len(block)
                    os.fsync(fd)
                finally:
                    os.close(fd)
                paths.append(path)
            trailing = os.read(input_fd, 1)
            if trailing:
                raise Refused("profile managed-component stream has trailing bytes")
            return {"operation": "update", "name": name,
                    "runtime_sha": runtime_sha, "managed_artifacts": paths,
                    "managed_artifact_dir": staging_dir,
                    "workspace_path": None, "repository": None,
                    "unsafe_recurse": False, "reassign": False}
        except BaseException:
            shutil.rmtree(staging_dir)
            raise
    if request["operation"] == "exec":
        if set(request) != {"schema_version", "operation", "name",
                            "guest_command", "command_timeout_seconds"}:
            raise Refused("guest exec request has an incomplete schema")
        name = request.get("name")
        policy = _core()._instance_policy()
        if (not isinstance(name, str) or not policy.PROFILE_NAME.fullmatch(name)
                or name in policy.RESERVED_NAMES):
            raise Refused("profile selector is outside its allowed grammar")
        command = request.get("guest_command")
        if (not isinstance(command, list)
                or not 1 <= len(command) <= MAX_GUEST_COMMAND_ARGUMENTS
                or not command[0]
                or any(not isinstance(argument, str) or "\0" in argument
                       or any((ord(character) < 0x20 and character not in "\n\t")
                              or ord(character) == 0x7f
                              for character in argument)
                       for argument in command)):
            raise Refused("guest exec argv is malformed or outside its fixed bound")
        try:
            command_bytes = sum(len(argument.encode("utf-8", errors="strict"))
                                for argument in command)
        except UnicodeError as error:
            raise Refused("guest exec argv is not valid UTF-8") from error
        if command_bytes > MAX_GUEST_COMMAND_BYTES:
            raise Refused("guest exec argv exceeds its fixed byte bound")
        timeout_seconds = request.get("command_timeout_seconds")
        if (type(timeout_seconds) is not int
                or not 1 <= timeout_seconds <= MAX_GUEST_COMMAND_TIMEOUT):
            raise Refused("guest exec timeout is outside its fixed 1..3600 second bound")
        return {"operation": "exec", "name": name, "runtime_sha": None,
                "workspace_path": None, "repository": None,
                "unsafe_recurse": False, "reassign": False,
                "guest_command": command,
                "command_timeout_seconds": timeout_seconds}

    # Lifecycle/catalog helpers have no second input channel. Preserve their
    # original closed request contract by rejecting trailing bytes to EOF.
    trailing_data = bytearray()
    while len(trailing_data) <= MAX_REQUEST:
        try:
            block = os.read(input_fd, min(1024, MAX_REQUEST + 1 - len(trailing_data)))
        except InterruptedError:
            continue
        if not block:
            break
        trailing_data.extend(block)
    if trailing_data:
        raise Refused("profile control request has trailing bytes")
    if request["operation"] == "profiles-list":
        if set(request) != {"schema_version", "operation"}:
            raise Refused("profile list request has an incomplete schema")
        return {"operation": request["operation"], "name": None, "runtime_sha": None,
                "workspace_path": None, "repository": None,
                "unsafe_recurse": False, "reassign": False}
    if request["operation"] in ("runtime-inventory", "runtime-prune-dry-run",
                                  "runtime-prune"):
        if set(request) != {"schema_version", "operation"}:
            raise Refused("runtime inventory/prune request has an incomplete schema")
        return {"operation": request["operation"], "name": None, "runtime_sha": None,
                "workspace_path": None, "repository": None,
                "unsafe_recurse": False, "reassign": False}
    name = request.get("name")
    policy = _core()._instance_policy()
    if (not isinstance(name, str) or not policy.PROFILE_NAME.fullmatch(name)
            or name in policy.RESERVED_NAMES):
        raise Refused("profile selector is outside its allowed grammar")
    if request["operation"] == "profiles-show":
        if set(request) != {"schema_version", "operation", "name"}:
            raise Refused("profile show request has an incomplete schema")
        return {"operation": request["operation"], "name": name, "runtime_sha": None,
                "workspace_path": None, "repository": None,
                "unsafe_recurse": False, "reassign": False}
    if request["operation"] == "mcp":
        enabled = request.get("mcp_enabled")
        expected = {"schema_version", "operation", "name", "mcp_enabled"}
        if type(enabled) is not bool:
            raise Refused("native MCP enabled setting must be a boolean")
        if enabled:
            expected.add("ticket_store")
        if set(request) != expected:
            raise Refused("native MCP settings request has an incomplete schema")
        ticket_store = request.get("ticket_store")
        try:
            _mcp_settings_policy().encode_settings(
                enabled=enabled, ticket_store=ticket_store)
        except ValueError as error:
            raise Refused(f"native MCP settings request is invalid: {error}") from error
        return {"operation": "mcp", "name": name, "runtime_sha": None,
                "workspace_path": None, "repository": None,
                "unsafe_recurse": False, "reassign": False,
                "mcp_enabled": enabled, "ticket_store": ticket_store}
    workspace_path = repository = None
    unsafe_recurse = reassign = False
    workspace_mode = None
    expected_profile_identity = None
    if request["operation"] == "install":
        expected = {"schema_version", "operation", "name", "runtime_sha"}
        if set(request) not in (expected, expected | {"workspace_mode"}):
            raise Refused("profile runtime selection request has an incomplete schema")
        runtime_sha = request["runtime_sha"]
        if not isinstance(runtime_sha, str) or re.fullmatch(r"[0-9a-f]{40}", runtime_sha) is None:
            raise Refused("profile runtime pin must be a complete lowercase commit SHA")
        if "workspace_mode" in request:
            workspace_mode = request["workspace_mode"]
            if workspace_mode not in ("host-assigned", "guest-local"):
                raise Refused("profile workspace mode is unsupported")
    elif request["operation"] == "up":
        required = {"schema_version", "operation", "name"}
        workspace_fields = {"workspace_path", "repository", "unsafe_recurse", "reassign"}
        if set(request) not in (required, required | workspace_fields):
            raise Refused("profile up request has an incomplete workspace schema")
        if set(request) == required:
            workspace_path = repository = None
            unsafe_recurse = reassign = False
        else:
            workspace_path = request["workspace_path"]
            repository = request["repository"]
            unsafe_recurse = request["unsafe_recurse"]
            reassign = request["reassign"]
            if (not isinstance(workspace_path, str) or not isinstance(repository, str)
                    or type(unsafe_recurse) is not bool or type(reassign) is not bool):
                raise Refused("profile up workspace request has invalid field types")
        runtime_sha = None
    elif request["operation"] in ("down", "remove"):
        expected = {"schema_version", "operation", "name"}
        identity_field = "expected_profile_identity"
        if set(request) not in (expected, expected | {identity_field}):
            raise Refused("profile cleanup request has an incomplete identity schema")
        if identity_field in request:
            expected_profile_identity = _validate_profile_cleanup_identity(
                request[identity_field])
        runtime_sha = None
        workspace_path = repository = None
        unsafe_recurse = reassign = False
    else:
        if set(request) != {"schema_version", "operation", "name"}:
            raise Refused("profile lifecycle request has an incomplete schema")
        runtime_sha = None
        workspace_path = repository = None
        unsafe_recurse = reassign = False
    result = {"operation": request["operation"], "name": name, "runtime_sha": runtime_sha,
              "workspace_path": workspace_path, "repository": repository,
              "unsafe_recurse": unsafe_recurse, "reassign": reassign}
    if request["operation"] == "install":
        result["workspace_mode"] = workspace_mode
    if expected_profile_identity is not None:
        result["expected_profile_identity"] = expected_profile_identity
    return result


def _reject_duplicate_pairs(pairs):
    record = {}
    for key, value in pairs:
        if key in record:
            raise Refused("profile control request contains a duplicate JSON key")
        record[key] = value
    return record


def _read_bootstrap_file(path: pathlib.Path, *, limit: int) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise Refused("authenticated bootstrap runtime input is unavailable") from error
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or info.st_size < 1 or info.st_size > limit):
            raise Refused("authenticated bootstrap runtime input has unsafe metadata")
        payload = bytearray()
        while block := os.read(fd, min(65536, limit + 1 - len(payload))):
            payload.extend(block)
            if len(payload) > limit:
                raise Refused("authenticated bootstrap runtime input exceeds its bound")
        if len(payload) != info.st_size:
            raise Refused("authenticated bootstrap runtime input changed while reading")
        return bytes(payload)
    finally:
        os.close(fd)


def main(argv: list[str] | None = None) -> int:
    # This root-owned entrypoint loads modules from immutable pinned runtimes.
    # -I isolates imports/environment but still permits bytecode-cache writes.
    sys.dont_write_bytecode = True
    argv = sys.argv[1:] if argv is None else argv
    route_operation = None
    request: dict[str, Any] | None = None
    try:
        if os.geteuid() != 0:
            raise Refused("profile control requires its fixed root-owned sudo entrypoint")
        if (len(argv) == 9 and argv[0] == "--install-bootstrap-runtime"
                and argv[1] == "--sha" and argv[3] == "--archive"
                and argv[5] == "--proof" and argv[7] == "--owner-uid"):
            runtime_sha = argv[2]
            if re.fullmatch(r"[0-9a-f]{40}", runtime_sha) is None:
                raise Refused("authenticated bootstrap runtime SHA is malformed")
            try:
                owner_uid = int(argv[8])
            except ValueError as error:
                raise Refused("authenticated bootstrap owner UID is malformed") from error
            if not 1 <= owner_uid < 2**32 - 1:
                raise Refused("authenticated bootstrap owner UID is out of range")
            archive = _read_bootstrap_file(
                pathlib.Path(argv[4]), limit=MAX_RUNTIME_ARCHIVE_BYTES)
            proof = _read_bootstrap_file(
                pathlib.Path(argv[6]), limit=MAX_RUNTIME_GIT_PROOF_BYTES)
            _install_runtime_archive(
                runtime_sha, archive, proof,
                bootstrap_runtime_root=pathlib.Path("/opt/little-mester/v3"),
                bootstrap_owner_uid=owner_uid)
            print(f"profile_runtime_bootstrap=PASS sha={runtime_sha}", flush=True)
            return 0
        if argv:
            if argv == ["verify-control-manifest"]:
                manifest = _verify_control_manifest(required=False)
                print("control_manifest=verified" if manifest is not None
                      else "control_manifest=absent", flush=True)
                return 0
            if argv == ["singleton-start-guard"]:
                _singleton_start_guard()
                return 0
            if argv and argv[0] == "interactive":
                if (len(argv) != 3 or argv[1] not in ("ssh", "auth", "tui")
                        or re.fullmatch(r"[a-z][a-z0-9-]{0,31}", argv[2]) is None
                        or argv[2] in _core()._instance_policy().RESERVED_NAMES):
                    raise Refused("unsupported fixed interactive profile invocation")
                route_operation = argv[1]
                request = {
                    "operation": argv[1], "name": argv[2], "runtime_sha": None,
                    "workspace_path": None, "repository": None,
                    "unsafe_recurse": False, "reassign": False,
                }
            else:
                request = None
            if request is not None:
                pass
            elif (len(argv) == 3 and argv[0] == "service"
                    and argv[1] in ("qemu", "proxy", "proxy-ready", "metrics", "metrics-ready",
                                    "workspace", "workspace-socket-ready")
                    and re.fullmatch(r"[a-z][a-z0-9-]{0,31}", argv[2])):
                if argv[1] == "qemu":
                    _service_qemu(argv[2])
                    return 2
                if argv[1] == "proxy":
                    _service_proxy(argv[2])
                    return 2
                if argv[1] == "metrics":
                    _service_metrics(argv[2])
                    return 2
                if argv[1] == "metrics-ready":
                    _service_metrics_ready(argv[2])
                    return 0
                if argv[1] == "workspace":
                    _service_workspace(argv[2])
                    return 0
                if argv[1] == "workspace-socket-ready":
                    _service_workspace_socket_ready(argv[2])
                    return 0
                _service_proxy_ready(argv[2])
                return 0
            elif (len(argv) == 4 and argv[0] == "service" and argv[1] == "qmp-stop"
                    and re.fullmatch(r"[a-z][a-z0-9-]{0,31}", argv[2])):
                _service_qmp_stop(argv[2], argv[3])
                return 0
            elif (len(argv) == 4 and argv[0] == "service" and argv[1] == "guest-ready"
                    and re.fullmatch(r"[a-z][a-z0-9-]{0,31}", argv[2])):
                _service_guest_ready(argv[2], argv[3])
                return 0
            elif (len(argv) == 4 and argv[0] == "service" and argv[1] == "qmp-status"
                    and re.fullmatch(r"[a-z][a-z0-9-]{0,31}", argv[2])):
                _service_qmp_status(argv[2], argv[3])
                return 0
            elif request is None:
                raise Refused("unsupported fixed profile service invocation")
        else:
            request = _read_request()
        if request["operation"] in ("ssh", "tui"):
            route_operation = request["operation"]
            _profile_route_event(request["operation"], "request_received")
        raw_uid = os.environ.get("SUDO_UID", "")
        if not re.fullmatch(r"[1-9][0-9]{0,9}", raw_uid):
            raise Refused("profile control request has no valid sudo invoking UID")
        caller_uid = int(raw_uid)
        if caller_uid >= 2**32 - 1:
            raise Refused("profile control request has an out-of-range sudo invoking UID")
        if request["operation"] in ("ssh", "tui"):
            _profile_route_event(request["operation"], "maintenance_lock_wait")
        maintenance_fd = (_take_readonly_maintenance_lock()
                          if request["operation"] == "verify"
                          else _take_maintenance_lock(exclusive=False))
        if request["operation"] in ("ssh", "tui"):
            _profile_route_event(request["operation"], "maintenance_lock_acquired")
        try:
            runtime_options = {}
            mcp_options = {}
            workspace_options = {}
            if request.get("runtime_archive") is not None:
                runtime_options["runtime_archive"] = request["runtime_archive"]
                runtime_options["runtime_git_proof"] = request["runtime_git_proof"]
            if request.get("managed_artifacts") is not None:
                runtime_options["managed_artifacts"] = request["managed_artifacts"]
            if request["operation"] == "mcp":
                mcp_options = {
                    "mcp_enabled": request["mcp_enabled"],
                    "ticket_store": request.get("ticket_store"),
                }
            if request.get("workspace_mode") is not None:
                workspace_options["workspace_mode"] = request["workspace_mode"]
            return _owner_operation(
                request["operation"], request["name"], request["runtime_sha"], caller_uid,
                request["workspace_path"], request["repository"],
                request["unsafe_recurse"], request["reassign"],
                maintenance_lock_fd=maintenance_fd,
                guest_command=request.get("guest_command"),
                command_timeout_seconds=request.get("command_timeout_seconds", 300),
                **mcp_options,
                **workspace_options,
                **({"expected_profile_identity": request["expected_profile_identity"]}
                   if "expected_profile_identity" in request else {}),
                **runtime_options)
        finally:
            os.close(maintenance_fd)
            artifact_dir = request.get("managed_artifact_dir")
            if artifact_dir is not None:
                info = os.lstat(artifact_dir)
                if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                        or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700
                        or pathlib.Path(artifact_dir).parent != pathlib.Path("/run")
                        or not pathlib.Path(artifact_dir).name.startswith(
                            "lm-profile-component-")):
                    raise Refused("managed-component temporary directory identity is unsafe")
                shutil.rmtree(artifact_dir)
    except (OSError, KeyError, Refused, ValueError, subprocess.SubprocessError) as error:
        artifact_dir = request.get("managed_artifact_dir") if isinstance(request, dict) else None
        if artifact_dir is not None and pathlib.Path(artifact_dir).parent == pathlib.Path("/run"):
            try:
                info = os.lstat(artifact_dir)
                if (stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode)
                        and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o700
                        and pathlib.Path(artifact_dir).name.startswith("lm-profile-component-")):
                    shutil.rmtree(artifact_dir)
            except FileNotFoundError:
                pass
            except OSError:
                pass
        if route_operation in PROFILE_ROUTE_TRACE_OPERATIONS:
            _profile_route_event(route_operation, "helper_refused")
        print(f"REFUSED: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

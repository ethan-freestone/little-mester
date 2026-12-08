#!/usr/bin/env python3
"""Opt-in disposable-VM mechanism reproducer for the production proc mount.

This is a mechanism reproducer using production primitives; controlled unit
approximation. It is not full production bootstrap/equivalence or qualification.
It runs only the production namespace recipe, a small parent UID/GID-map
handshake, a direct PID1 fork wrapper, and the production final-root operation
through the restricted-proc mount attempt. It never enters candidate order,
workspace execution, pivot_root, or virtiofsd.

The root-only evidence directory contains all raw unit text, mountinfo, and
time-correlated host-wide kernel-journal output. Journal observations are never
attributed to the diagnostic child. Stdout contains only the allowlisted report.
Importing this file and invoking it without both explicit acknowledgements is
inert. The disposable-host marker is an owner attestation, not VM detection.
"""

from __future__ import annotations

import argparse
import errno
import fcntl
import grp
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import pathlib
import pwd
import re
import select
import shlex
import signal
import stat
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Any

# Production modules are loaded by file path below; never write bytecode into
# their protected installation trees, even if the caller omitted Python -B.
sys.dont_write_bytecode = True

LABEL = "mechanism reproducer using production primitives; controlled unit approximation"
NOT_QUALIFICATION = "not full production bootstrap/equivalence or qualification"
CONTROL_HELPER = pathlib.Path("/usr/libexec/little-mester-vm/profile-control")
SYSTEMD_UNIT_ROOT = pathlib.Path("/run/systemd/system")
PROFILE_STATE_ROOT = pathlib.Path("/var/lib/little-mester-vm")
EVIDENCE_PARENT = PROFILE_STATE_ROOT / "diagnostics"
EVIDENCE_ROOT = EVIDENCE_PARENT / "workspace-proc-mount-repro"
SYSTEMCTL = "/usr/bin/systemctl"
JOURNALCTL = "/usr/bin/journalctl"
CODE_LOCK_PARENT = pathlib.Path("/etc/little-mester-vm")
CODE_LOCK_NAME = "code-update.lock"
CODE_MARKER_NAME = "code-update.in-progress"
MAX_UNIT_BYTES = 128 * 1024
MAX_PIPE_LINE = 4096
MAX_SYSTEMD_PROPERTIES_BYTES = 128 * 1024
MAX_SYSTEMD_JOBS_BYTES = 256 * 1024
MAX_SOURCE_STATUS_BYTES = 128 * 1024
MAX_MOUNTINFO_BYTES = 16 * 1024 * 1024
MAX_JOURNAL_BYTES = 512 * 1024
MAX_JOURNAL_LINES = 64
MAX_ATTEMPT_BYTES = 128 * 1024
SUPPORTED_SYSTEMD_VERSION = "systemd 255"
MAP_HANDSHAKE_SECONDS = 12.0
PID1_SECONDS = 18.0
SYSTEMD_START_SECONDS = 45.0
DIAGNOSTIC_START_SECONDS = 30
DIAGNOSTIC_STOP_SECONDS = 5
DIAGNOSTIC_WRAPPER_DEADLINE_SECONDS = 35
DIAGNOSTIC_UNIT_PREFIX = "little-mester-vm-workspace-proc-repro-"
DIAGNOSTIC_RUNTIME_PREFIX = "little-mester-vm-workspace-proc-repro-"
MANAGER_MOUNTINFO_NAME = "manager-mountinfo.raw"
MANAGER_MOUNTINFO_PATH = "/proc/1/mountinfo"
MANAGER_MOUNTINFO_NAMESPACE_PATTERN = r"mnt:\[[0-9]{1,20}\]"
OWNER_MARKER_RELATIVE = pathlib.Path(
    ".config/little-mester-vm/disposable-host-marker.json")
OWNER_MARKER_PURPOSE = "workspace-proc-mount-mechanism-reproducer"

CAPABILITY_FIELDS = ("CapEff", "CapPrm", "CapBnd", "CapInh", "CapAmb")
STATUS_FIELDS = frozenset((*CAPABILITY_FIELDS, "NoNewPrivs", "Seccomp", "Seccomp_filters"))
NAMESPACE_NAMES = ("user", "mnt", "pid", "pid_for_children", "net")
SAFE_STAGES = frozenset({
    "unshare-user-namespace",
    "unshare-mount-pid-network-namespaces",
    "make-mount-tree-private",
    "bind-minimal-root",
    "mount-readonly-procfs",
    "mount-verification",
    "parent-map-handshake",
    "pid1-fork",
    "namespace-recipe",
    "wrapper-timeout",
    "wrapper-protocol",
})
SAFE_OPERATIONS = frozenset({
    "mount",
    "unshare(CLONE_NEWUSER)",
    "unshare(CLONE_NEWNS|CLONE_NEWPID|CLONE_NEWNET)",
    "write-uid-gid-maps",
    "fork",
    "verify-restricted-proc",
    "unknown",
})

# This fixed property set includes sandbox, mount, identity, seccomp, and
# lifecycle properties. Unknown or missing properties fail closed.
SYSTEMD_PROPERTIES = (
    "Id", "Names", "Following", "Description", "FragmentPath", "DropInPaths",
    "NeedDaemonReload", "LoadState", "DefaultDependencies", "Transient", "SliceOf",
    "Requires", "Requisite", "Wants", "BindsTo", "PartOf", "Upholds", "RequiredBy",
    "RequisiteOf", "WantedBy", "BoundBy", "UpheldBy", "ConsistsOf", "Conflicts",
    "ConflictedBy", "Before", "After", "OnSuccess", "OnSuccessOf", "OnFailure",
    "OnFailureOf", "Triggers", "TriggeredBy", "PropagatesReloadTo",
    "ReloadPropagatedFrom", "PropagatesStopTo", "StopPropagatedFrom", "JoinsNamespaceOf",
    "RequiresMountsFor", "Type", "NotifyAccess", "ExecCondition", "ExecConditionEx",
    "ExecStartPre", "ExecStartPreEx", "ExecStart", "ExecStartEx", "ExecStartPost",
    "ExecStartPostEx", "ExecReload", "ExecReloadEx", "ExecStop", "ExecStopEx",
    "ExecStopPost", "ExecStopPostEx", "User", "Group", "SupplementaryGroups",
    "DynamicUser", "PAMName", "RootDirectory", "RootDirectoryStartOnly", "RootImage",
    "RootHash", "RootHashPath", "RootHashSignature",
    "RootHashSignaturePath", "RootVerity", "RootEphemeral",
    "ExtensionDirectories", "ExtensionImages", "MountImages", "WorkingDirectory",
    "Environment", "EnvironmentFiles", "PassEnvironment", "UnsetEnvironment",
    "ExecSearchPath", "SetLoginEnvironment", "ImportCredential", "UMask", "SecureBits",
    "RemoveIPC", "NoNewPrivileges",
    "CapabilityBoundingSet", "AmbientCapabilities", "ProtectKernelTunables",
    "ProtectKernelModules", "ProtectControlGroups", "ProtectHome", "ProtectSystem",
    "ProtectProc", "ProcSubset", "ProtectKernelLogs", "ProtectHostname", "ProtectClock",
    "PrivateTmp", "PrivateDevices", "PrivateNetwork", "PrivateUsers", "PrivateMounts",
    "PrivateIPC", "MountAPIVFS", "KeyringMode", "NetworkNamespacePath", "IPCNamespacePath",
    "RestrictSUIDSGID", "LockPersonality", "RestrictNamespaces", "RestrictAddressFamilies",
    "RestrictRealtime", "RestrictFileSystems", "RestrictNetworkInterfaces", "SystemCallFilter",
    "SystemCallLog", "SystemCallArchitectures", "SystemCallErrorNumber",
    "MemoryDenyWriteExecute", "DevicePolicy",
    "DeviceAllow", "IPAddressAllow", "IPAddressDeny", "SocketBindAllow", "SocketBindDeny",
    "ExecPaths", "NoExecPaths", "BindPaths", "BindReadOnlyPaths", "TemporaryFileSystem",
    "ReadWritePaths", "ReadOnlyPaths", "InaccessiblePaths", "MountFlags",
    "RuntimeDirectory", "RuntimeDirectoryMode", "RuntimeDirectoryPreserve",
    "RuntimeDirectorySymlink", "StateDirectorySymlink", "CacheDirectorySymlink",
    "LogsDirectorySymlink",
    "StateDirectory", "StateDirectoryMode", "CacheDirectory", "CacheDirectoryMode",
    "LogsDirectory", "LogsDirectoryMode", "ConfigurationDirectory", "ConfigurationDirectoryMode",
    "RemainAfterExit", "RuntimeMaxUSec", "TimeoutStartUSec",
    "TimeoutStopUSec", "TimeoutAbortUSec", "KillMode", "KillSignal", "RestartKillSignal",
    "FinalKillSignal", "SendSIGKILL", "SendSIGHUP", "Restart", "RestartMode", "ExitType",
    "RestartUSec",
    "RestartSteps", "RestartMaxDelayUSec", "AppArmorProfile", "SELinuxContext",
    "SmackProcessLabel", "StandardInput", "StandardOutput", "StandardError", "OOMPolicy",
    "LogNamespace", "ActiveState", "SubState", "Result", "MainPID", "ControlGroup",
)
EMPTY_EXEC_HOOKS = frozenset({
    "ExecCondition", "ExecConditionEx", "ExecStartPre", "ExecStartPreEx", "ExecStartPost",
    "ExecStartPostEx", "ExecReload", "ExecReloadEx", "ExecStop", "ExecStopEx",
    "ExecStopPost", "ExecStopPostEx",
})
OMITTED_EMPTY_PROPERTIES = frozenset({
    "EnvironmentFiles", "RuntimeDirectorySymlink", "StateDirectorySymlink",
    "CacheDirectorySymlink", "LogsDirectorySymlink", "SocketBindAllow", "SocketBindDeny",
})
EMPTY_OPTIONAL_PROPERTIES = EMPTY_EXEC_HOOKS | OMITTED_EMPTY_PROPERTIES
UNPRINTABLE_SOURCE_DIRECTIVES = frozenset({
    "RootImageOptions", "SetCredential", "SetCredentialEncrypted",
    "LoadCredential", "LoadCredentialEncrypted",
})
UNIT_DEPENDENCY_PROPERTIES = frozenset({
    "Requires", "Requisite", "Wants", "BindsTo", "PartOf", "Upholds", "RequiredBy",
    "RequisiteOf", "WantedBy", "BoundBy", "UpheldBy", "ConsistsOf", "Conflicts",
    "ConflictedBy", "Before", "After", "OnSuccess", "OnSuccessOf", "OnFailure",
    "OnFailureOf", "Triggers", "TriggeredBy", "PropagatesReloadTo",
    "ReloadPropagatedFrom", "PropagatesStopTo", "StopPropagatedFrom", "JoinsNamespaceOf",
    "RequiresMountsFor", "SliceOf",
})
VOLATILE_PROPERTIES = frozenset({"ActiveState", "SubState", "Result", "MainPID", "ControlGroup"})
SOURCE_RELATION_PROPERTIES = frozenset({
    "Requires", "Requisite", "Wants", "BindsTo", "PartOf", "Upholds", "Conflicts",
    "Before", "After", "OnSuccess", "OnFailure", "Triggers", "TriggeredBy",
    "PropagatesReloadTo", "ReloadPropagatedFrom", "PropagatesStopTo",
    "StopPropagatedFrom", "JoinsNamespaceOf",
})
START_OR_STOP_TRIGGER_PROPERTIES = frozenset({
    "OnSuccess", "OnSuccessOf", "OnFailure", "OnFailureOf", "Triggers", "TriggeredBy",
    "PropagatesStopTo", "StopPropagatedFrom",
})
STATIC_UNIT_DEPENDENCIES = {
    "Requires": frozenset({"sysinit.target", "system.slice"}),
    "Wants": frozenset({"tmp.mount"}),
    "Conflicts": frozenset({"shutdown.target"}),
    "Before": frozenset({"shutdown.target"}),
    "After": frozenset({
        "sysinit.target", "basic.target", "system.slice", "tmp.mount",
        "systemd-tmpfiles-setup.service", "systemd-journald.socket",
    }),
}
AUTHORIZED_PROPERTY_SUBSTITUTIONS = frozenset({
    "Id", "Names", "Description", "FragmentPath", "DropInPaths", "Type", "NotifyAccess",
    "ExecStart", "ExecStartEx", "ExecStartPost", "ExecStartPostEx",
    "ProtectKernelTunables", "ReadWritePaths", "RuntimeDirectory", "RemainAfterExit",
    "TimeoutStartUSec", "TimeoutStopUSec", "TimeoutAbortUSec",
    "RequiresMountsFor",
})
SYSCALL_PROPERTIES = (
    "RestrictNamespaces", "RestrictAddressFamilies", "SystemCallFilter",
    "SystemCallArchitectures", "SystemCallErrorNumber",
)
HARDENING_PROPERTIES = (
    "NoNewPrivileges", "CapabilityBoundingSet", "AmbientCapabilities",
    "ProtectKernelTunables", "ProtectKernelModules", "ProtectControlGroups",
    "ProtectHome", "ProtectSystem", "ProtectProc", "ProcSubset", "PrivateUsers",
    "PrivateNetwork", "PrivateDevices", "RestrictSUIDSGID", "LockPersonality",
    "DevicePolicy", "DeviceAllow",
)


class Refused(RuntimeError):
    """A precondition or exact-identity check refused the diagnostic."""


def _take_preimport_code_lease() -> int:
    """Lease the fixed-code update lock before importing the installed helper."""
    if os.geteuid() != 0:
        raise Refused("installed helper lease requires host root")
    directory_fd = -1
    lock_fd = -1
    try:
        directory_fd = os.open(
            CODE_LOCK_PARENT,
            os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
        directory_info = os.fstat(directory_fd)
        if (not stat.S_ISDIR(directory_info.st_mode) or directory_info.st_uid != 0
                or directory_info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
            raise Refused("installed helper lock directory is unsafe")
        control_gid = grp.getgrnam("lm-vm-control").gr_gid
        lock_fd = os.open(
            CODE_LOCK_NAME, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=directory_fd)
        info = os.fstat(lock_fd)
        access = fcntl.fcntl(lock_fd, fcntl.F_GETFL) & os.O_ACCMODE
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != 0 or info.st_gid != control_gid
                or stat.S_IMODE(info.st_mode) != 0o660 or info.st_size != 0
                or access != os.O_RDWR):
            raise Refused("installed helper lock identity is unsafe")
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise Refused("installed code is being updated") from error
        try:
            os.stat(CODE_MARKER_NAME, dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise Refused("an incomplete installed-code update is present")
        result = lock_fd
        lock_fd = -1
        return result
    except Refused:
        raise
    except (OSError, KeyError) as error:
        raise Refused("installed helper code lease is unavailable") from error
    finally:
        if lock_fd >= 0:
            os.close(lock_fd)
        if directory_fd >= 0:
            os.close(directory_fd)


@dataclass(frozen=True)
class DiagnosticUnit:
    variant: str
    unit_name: str
    runtime_name: str
    runtime_path: pathlib.Path
    unit_bytes: bytes
    dropin_bytes: bytes
    unit_path: pathlib.Path
    dropin_dir: pathlib.Path


@dataclass(frozen=True)
class ManagerMountSnapshot:
    namespace: str
    mountinfo: bytes
    sha256: str
    mountpoints: frozenset[str]


def _load_module(name: str, path: pathlib.Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    if spec is None or spec.loader is None:
        raise Refused("a fixed production module is unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _read_protected_file(path: pathlib.Path, *, max_bytes: int,
                         expected_mode: int | None = None) -> bytes:
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except OSError as error:
        raise Refused("a required protected source file is unavailable") from error
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH) or info.st_nlink != 1
                or info.st_size < 0 or info.st_size > max_bytes
                or (expected_mode is not None
                    and stat.S_IMODE(info.st_mode) != expected_mode)):
            raise Refused("a required protected source file has unsafe metadata")
        payload = bytearray()
        while block := os.read(fd, min(65536, max_bytes + 1 - len(payload))):
            payload.extend(block)
            if len(payload) > max_bytes:
                raise Refused("a required protected source file exceeds its size bound")
        return bytes(payload)
    finally:
        os.close(fd)


def _load_control():
    source = _read_protected_file(CONTROL_HELPER, max_bytes=4 * 1024 * 1024,
                                  expected_mode=0o755)
    module = _load_module("workspace_proc_mount_repro_profile_control", CONTROL_HELPER)
    if hashlib.sha256(source).hexdigest() != hashlib.sha256(
            pathlib.Path(module.__file__).read_bytes()).hexdigest():
        raise Refused("the profile-control helper changed while it was loaded")
    return module


def _safe_directory(path: pathlib.Path, *, mode: int, create: bool = False) -> os.stat_result:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        if not create:
            raise Refused("a required private directory is unavailable")
        try:
            os.mkdir(path, mode)
        except OSError as error:
            raise Refused("a private directory could not be created") from error
        info = os.lstat(path)
    except OSError as error:
        raise Refused("a required private directory cannot be inspected") from error
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode) != mode):
        raise Refused("a private directory has unsafe identity or mode")
    return info


def _prepare_evidence_root(token: str) -> pathlib.Path:
    root_info = os.lstat(PROFILE_STATE_ROOT)
    if (not stat.S_ISDIR(root_info.st_mode) or stat.S_ISLNK(root_info.st_mode)
            or root_info.st_uid != 0 or root_info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
        raise Refused("the profile state root is not protected")
    _safe_directory(EVIDENCE_PARENT, mode=0o700, create=True)
    _safe_directory(EVIDENCE_ROOT, mode=0o700, create=True)
    run_dir = EVIDENCE_ROOT / token
    _safe_directory(run_dir, mode=0o700, create=True)
    _safe_directory(run_dir / "units", mode=0o700, create=True)
    for variant in ("a", "b"):
        _safe_directory(run_dir / variant, mode=0o700, create=True)
    return run_dir


def _write_private_file(path: pathlib.Path, payload: bytes) -> os.stat_result:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as error:
        raise Refused("a private evidence file could not be created") from error
    try:
        os.fchown(fd, 0, 0)
        os.fchmod(fd, 0o600)
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise Refused("a private evidence file write made no progress")
            view = view[written:]
        os.fsync(fd)
        return os.fstat(fd)
    finally:
        os.close(fd)


def _read_private_file(path: pathlib.Path, *, max_bytes: int) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError as error:
        raise Refused("a private evidence file is unavailable") from error
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or info.st_size < 0 or info.st_size > max_bytes):
            raise Refused("a private evidence file has unsafe identity or size")
        content = bytearray()
        while block := os.read(fd, min(65536, max_bytes + 1 - len(content))):
            content.extend(block)
            if len(content) > max_bytes:
                raise Refused("a private evidence file exceeds its size bound")
        return bytes(content)
    finally:
        os.close(fd)


def _marker_path(owner_uid: int) -> pathlib.Path:
    try:
        home = pathlib.Path(pwd.getpwuid(owner_uid).pw_dir)
    except (KeyError, OSError) as error:
        raise Refused("the profile owner account is unavailable") from error
    return home / OWNER_MARKER_RELATIVE


def _verify_marker_ancestry(path: pathlib.Path, owner_uid: int) -> None:
    home = pathlib.Path(pwd.getpwuid(owner_uid).pw_dir)
    cursor = pathlib.Path(path.anchor)
    relative = home.relative_to(pathlib.Path(path.anchor))
    for component in (*relative.parts, ".config", "little-mester-vm"):
        cursor = cursor / component
        try:
            info = os.lstat(cursor)
        except OSError as error:
            raise Refused("the owner disposable-host marker directory is unavailable") from error
        sticky_root_directory = info.st_uid == 0 and bool(info.st_mode & stat.S_ISVTX)
        writable = bool(info.st_mode & (stat.S_IWGRP | stat.S_IWOTH))
        if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid not in (0, owner_uid) or writable and not sticky_root_directory):
            raise Refused("the owner disposable-host marker ancestry is unsafe")


def _read_owner_marker(owner_uid: int, profile: str, vm_name: str) -> str:
    if re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", vm_name) is None:
        raise Refused("the disposable VM acknowledgement is malformed")
    path = _marker_path(owner_uid)
    _verify_marker_ancestry(path, owner_uid)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError as error:
        raise Refused("the owner disposable-host marker is unavailable") from error
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner_uid
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or info.st_size <= 0 or info.st_size > 4096):
            raise Refused("the owner disposable-host marker has unsafe metadata")
        raw = bytearray()
        while block := os.read(fd, min(1024, 4097 - len(raw))):
            raw.extend(block)
            if len(raw) > 4096:
                raise Refused("the owner disposable-host marker exceeds its bound")
    finally:
        os.close(fd)
    try:
        marker = json.loads(raw, object_pairs_hook=_reject_duplicate_pairs)
    except (UnicodeError, json.JSONDecodeError, Refused) as error:
        raise Refused("the owner disposable-host marker is malformed") from error
    if (type(marker) is not dict
            or set(marker) != {"schema", "vm_name", "profile", "purpose", "expires_unix"}
            or type(marker.get("schema")) is not int or marker.get("schema") != 1
            or marker.get("vm_name") != vm_name
            or marker.get("profile") != profile
            or marker.get("purpose") != OWNER_MARKER_PURPOSE
            or type(marker.get("expires_unix")) is not int
            or marker["expires_unix"] <= int(time.time())
            or marker["expires_unix"] > int(time.time()) + 24 * 60 * 60):
        raise Refused("the owner marker does not authorize this disposable VM/profile")
    return hashlib.sha256(raw).hexdigest()


def _reject_duplicate_pairs(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise Refused("duplicate owner marker fields")
        value[key] = item
    return value


def _systemctl(args: list[str], *, timeout: float = 8.0,
               stdout=subprocess.DEVNULL) -> subprocess.CompletedProcess:
    try:
        return subprocess.run([SYSTEMCTL, "--no-pager", *args], stdin=subprocess.DEVNULL,
                              stdout=stdout, stderr=subprocess.DEVNULL,
                              timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as error:
        raise Refused("systemd could not complete a bounded diagnostic operation") from error


def parse_systemd_properties(payload: str, expected: tuple[str, ...] = tuple(SYSTEMD_PROPERTIES)
                             ) -> dict[str, str]:
    if not isinstance(payload, str) or len(payload) > 128 * 1024:
        raise Refused("effective systemd properties exceed their bound")
    if UNPRINTABLE_SOURCE_DIRECTIVES.intersection(expected):
        raise Refused("systemd 255 cannot safely serialize a requested complex-array property")
    observed: dict[str, str] = {}
    for line in payload.splitlines():
        key, separator, value = line.partition("=")
        if not separator or key not in expected or key in observed:
            raise Refused("effective systemd property output is malformed")
        if value == "[unprintable]":
            raise Refused("systemd returned an unprintable effective property")
        observed[key] = value
    missing = set(expected) - set(observed)
    unexpected = set(observed) - set(expected)
    if unexpected or missing - EMPTY_OPTIONAL_PROPERTIES:
        raise Refused("effective systemd property output is incomplete")
    for key in EMPTY_OPTIONAL_PROPERTIES.intersection(expected):
        # systemd 255's text serializer omits empty Exec*, EnvironmentFiles,
        # directory-symlink, and socket-bind arrays. Only these known empty
        # arrays are optional; a printed nonempty value remains intact for policy
        # validation to reject when it is not configured by the generated unit.
        observed.setdefault(key, "")
        if key in EMPTY_EXEC_HOOKS and observed[key] == "[]":
            observed[key] = ""
    return observed


def _get_systemd_properties(unit: str) -> dict[str, str]:
    result = _run_bounded_stdout(
        [SYSTEMCTL, "--no-pager", "show",
         f"--property={','.join(SYSTEMD_PROPERTIES)}", unit],
        max_bytes=MAX_SYSTEMD_PROPERTIES_BYTES, timeout=8)
    if result is None or result.returncode != 0:
        raise Refused("effective systemd properties are unavailable")
    try:
        payload = result.stdout.decode("ascii")
    except UnicodeError as error:
        raise Refused("effective systemd properties are not ASCII") from error
    return parse_systemd_properties(payload)


def _validate_loaded_identity(properties: dict[str, str], *, fragment: pathlib.Path,
                              dropins: tuple[pathlib.Path, ...]) -> None:
    expected_dropins = " ".join(str(path) for path in dropins)
    if (properties.get("LoadState") != "loaded"
            or properties.get("FragmentPath") != str(fragment)
            or properties.get("DropInPaths") != expected_dropins
            or properties.get("NeedDaemonReload") != "no"):
        raise Refused("loaded systemd unit identity or reload state is unexpected")


def _verify_loaded_file(path: pathlib.Path, expected: bytes, *, mode: int = 0o644) -> None:
    actual = _read_protected_file(path, max_bytes=MAX_UNIT_BYTES, expected_mode=mode)
    if (actual != expected
            or hashlib.sha256(actual).digest() != hashlib.sha256(expected).digest()):
        raise Refused("loaded systemd source file differs from its anchored digest")


def _validate_production_loaded_identity(properties: dict[str, str], *,
                                         production_unit: bytes, dropin: bytes,
                                         instance) -> None:
    fragment = pathlib.Path("/etc/systemd/system") / instance.workspace_unit
    dropin_path = instance.workspace_dropin
    _validate_loaded_identity(properties, fragment=fragment, dropins=(dropin_path,))
    _verify_loaded_file(fragment, production_unit)
    _verify_loaded_file(dropin_path, dropin)


def _validate_diagnostic_loaded_identity(properties: dict[str, str],
                                          unit: DiagnosticUnit) -> None:
    dropin_file = unit.dropin_dir / "90-diagnostic-workspace.conf"
    _validate_loaded_identity(properties, fragment=unit.unit_path,
                              dropins=(dropin_file,))
    _verify_loaded_file(unit.unit_path, unit.unit_bytes, mode=0o600)
    _verify_loaded_file(dropin_file, unit.dropin_bytes, mode=0o600)


def _diagnostic_systemd_state(unit: str) -> str:
    result = _run_bounded_stdout(
        [SYSTEMCTL, "show", "--property=ActiveState", "--value", unit],
        max_bytes=1024, timeout=10)
    if result is None or result.returncode != 0:
        raise Refused("could not verify bounded diagnostic systemd state")
    try:
        state = result.stdout.decode("ascii").strip()
    except UnicodeError as error:
        raise Refused("diagnostic systemd state is not ASCII") from error
    if state not in ("inactive", "failed", "active", "activating", "deactivating", "reloading"):
        raise Refused("diagnostic systemd state is ambiguous")
    return state


def _diagnostic_has_pending_job(unit: str) -> bool:
    result = _run_bounded_stdout(
        [SYSTEMCTL, "list-jobs", "--no-legend", "--no-pager"],
        max_bytes=MAX_SYSTEMD_JOBS_BYTES, timeout=10)
    if result is None or result.returncode != 0:
        raise Refused("could not verify bounded systemd job state")
    try:
        lines = result.stdout.decode("ascii").splitlines()
    except UnicodeError as error:
        raise Refused("systemd job state is not ASCII") from error
    return any(unit in line.split() for line in lines)


def _assert_profile_stopped(control, instance) -> None:
    for unit in control._profile_unit_names(instance):
        if _diagnostic_systemd_state(unit) != "inactive" or _diagnostic_has_pending_job(unit):
            raise Refused("the selected assigned profile has an active service or pending job")


def _replace_once(payload: str, old: str, new: str) -> str:
    if payload.count(old) != 1:
        raise Refused("the generated production workspace unit has an unexpected shape")
    return payload.replace(old, new, 1)


def _build_one_unit(production: bytes, dropin: bytes, *, variant: str, token: str,
                    profile: str, vm_name: str, runner_path: pathlib.Path,
                    run_dir: pathlib.Path, instance, control,
                    manager_mountinfo_sha256: str,
                    manager_mount_namespace: str) -> DiagnosticUnit:
    if variant not in ("A", "B"):
        raise Refused("diagnostic variant is invalid")
    if (re.fullmatch(r"[0-9a-f]{64}", manager_mountinfo_sha256) is None
            or re.fullmatch(MANAGER_MOUNTINFO_NAMESPACE_PATTERN,
                            manager_mount_namespace) is None):
        raise Refused("manager mount snapshot identity is malformed")
    if len(production) > MAX_UNIT_BYTES or len(dropin) > 16 * 1024:
        raise Refused("generated profile workspace unit exceeds its fixed bound")
    try:
        text = production.decode("ascii")
        dropin_text = dropin.decode("ascii")
    except UnicodeError as error:
        raise Refused("generated profile workspace configuration is not ASCII") from error
    if not dropin_text.startswith("[Service]\n"):
        raise Refused("generated profile workspace drop-in has an unexpected shape")

    variant_suffix = variant.lower()
    stem = f"{DIAGNOSTIC_RUNTIME_PREFIX}{token}-{variant_suffix}"
    unit_name = f"{DIAGNOSTIC_UNIT_PREFIX}{token}-{variant_suffix}.service"
    runtime_name = stem
    runtime_path = pathlib.Path("/run") / runtime_name
    old_stem = instance.workspace_unit.removesuffix(".service")

    old_description = f"Description=Little Mester workspace export for profile {profile}\n"
    new_description = (
        f"Description=Little Mester diagnostic workspace proc mount reproducer {variant} "
        f"for profile {profile}\n")
    text = _replace_once(text, old_description, new_description)
    text = _replace_once(text, "Type=notify\nNotifyAccess=all\n",
                         "Type=oneshot\n")
    text = _replace_once(
        text, f"RuntimeDirectory={old_stem}-staging\n",
        f"RuntimeDirectory={runtime_name}\n")

    generated_exec = (
        f"ExecStart=/usr/bin/python3 -B -I {control.FIXED_HELPER} "
        f"service workspace {profile}\n")
    worker_argv = [
        "/usr/bin/python3", "-B", "-I", str(runner_path), "--unit-worker",
        "--profile", profile, "--vm-name", vm_name, "--run-token", token,
        "--evidence-dir", str(run_dir),
        "--manager-mountinfo-sha256", manager_mountinfo_sha256,
        "--manager-mount-namespace", manager_mount_namespace,
    ]
    diagnostic_exec = "ExecStart=" + " ".join(shlex.quote(item) for item in worker_argv) + "\n"
    text = _replace_once(text, generated_exec, diagnostic_exec)
    generated_post = (
        f"ExecStartPost=/usr/bin/python3 -B -I {control.FIXED_HELPER} "
        f"service workspace-socket-ready {profile}\n")
    text = _replace_once(text, generated_post, "ExecStartPost=\n")

    text = _replace_once(text, "TimeoutStartSec=45s\n",
                         f"TimeoutStartSec={DIAGNOSTIC_START_SECONDS}s\n")
    text = _replace_once(text, "TimeoutStopSec=10s\n",
                         f"TimeoutStopSec={DIAGNOSTIC_STOP_SECONDS}s\n")
    text = _replace_once(text, "Restart=no\n",
                         "Restart=no\nRemainAfterExit=yes\n")

    rw_lines = [line for line in text.splitlines(keepends=True)
                if line.startswith("ReadWritePaths=")]
    if len(rw_lines) != 1:
        raise Refused("generated profile workspace unit has no unique write-path property")
    rw_line = rw_lines[0]
    staging = f"/run/{old_stem}-staging"
    if rw_line.count(staging) != 1 or str(run_dir) in rw_line:
        raise Refused("generated profile workspace scratch path is ambiguous")
    new_rw_line = rw_line.replace(staging, str(runtime_path), 1)
    new_rw_line = new_rw_line.rstrip("\n") + f" {run_dir}\n"
    text = _replace_once(text, rw_line, new_rw_line)

    expected_tunable = "ProtectKernelTunables=yes\n"
    text = _replace_once(text, expected_tunable,
                         expected_tunable if variant == "A" else "ProtectKernelTunables=no\n")

    unit_path = SYSTEMD_UNIT_ROOT / unit_name
    dropin_dir = SYSTEMD_UNIT_ROOT / f"{unit_name}.d"
    return DiagnosticUnit(
        variant=variant,
        unit_name=unit_name,
        runtime_name=runtime_name,
        runtime_path=runtime_path,
        unit_bytes=text.encode("ascii"),
        dropin_bytes=dropin,
        unit_path=unit_path,
        dropin_dir=dropin_dir,
    )


def _normalize_ab_unit(payload: bytes) -> bytes:
    try:
        text = payload.decode("ascii")
    except UnicodeError as error:
        raise Refused("diagnostic workspace unit is not ASCII") from error
    lines = text.splitlines(keepends=True)
    output = []
    for line in lines:
        if line.startswith("Description="):
            line = "Description=<diagnostic-description>\n"
        elif line.startswith("RuntimeDirectory="):
            line = "RuntimeDirectory=<diagnostic-scratch>\n"
        elif line.startswith("ReadWritePaths="):
            line = re.sub(
                rf"/run/{re.escape(DIAGNOSTIC_RUNTIME_PREFIX)}[0-9a-f]{{24}}-[ab]",
                "/run/<diagnostic-scratch>", line)
        elif line == "ProtectKernelTunables=yes\n" or line == "ProtectKernelTunables=no\n":
            line = "ProtectKernelTunables=<A-or-B>\n"
        output.append(line)
    return "".join(output).encode("ascii")


def build_diagnostic_units(production: bytes, dropin: bytes, *, token: str,
                           profile: str, vm_name: str, runner_path: pathlib.Path,
                           run_dir: pathlib.Path, instance, control,
                           manager_mountinfo_sha256: str,
                           manager_mount_namespace: str
                           ) -> tuple[DiagnosticUnit, DiagnosticUnit]:
    if re.fullmatch(r"[0-9a-f]{24}", token) is None:
        raise Refused("diagnostic run identity is malformed")
    a_unit = _build_one_unit(
        production, dropin, variant="A", token=token, profile=profile,
        vm_name=vm_name, runner_path=runner_path, run_dir=run_dir,
        instance=instance, control=control,
        manager_mountinfo_sha256=manager_mountinfo_sha256,
        manager_mount_namespace=manager_mount_namespace)
    b_unit = _build_one_unit(
        production, dropin, variant="B", token=token, profile=profile,
        vm_name=vm_name, runner_path=runner_path, run_dir=run_dir,
        instance=instance, control=control,
        manager_mountinfo_sha256=manager_mountinfo_sha256,
        manager_mount_namespace=manager_mount_namespace)
    validate_diagnostic_pair(dropin, a_unit, b_unit)
    return a_unit, b_unit


def validate_diagnostic_pair(dropin: bytes, a_unit: DiagnosticUnit,
                             b_unit: DiagnosticUnit) -> None:
    if (a_unit.variant != "A" or b_unit.variant != "B"
            or a_unit.dropin_bytes != dropin or b_unit.dropin_bytes != dropin
            or _normalize_ab_unit(a_unit.unit_bytes) != _normalize_ab_unit(b_unit.unit_bytes)):
        raise Refused("A/B unit generation has an unexplained difference")
    for unit, expected in ((a_unit, "yes"), (b_unit, "no")):
        text = unit.unit_bytes.decode("ascii")
        if (text.count(f"ProtectKernelTunables={expected}\n") != 1
                or "service workspace " in text or "virtiofsd" in text
                or text.count("ExecStart=") != 1 or text.count("ExecStartPost=") != 1):
            raise Refused("diagnostic unit does not preserve the single allowed policy comparison")


def _parse_duration_usec(raw: str) -> int | None:
    if raw == "infinity":
        return None
    if re.fullmatch(r"[0-9]+", raw):
        return int(raw)
    units = {"us": 1, "µs": 1, "ms": 1000, "s": 1_000_000,
             "min": 60_000_000, "h": 3_600_000_000, "d": 86_400_000_000}
    matches = list(re.finditer(r"([0-9]+)\s*(us|µs|ms|min|s|h|d)", raw))
    if not matches or "".join(match.group(0) for match in matches).replace(" ", "") != raw.replace(" ", ""):
        return None
    return sum(int(match.group(1)) * units[match.group(2)] for match in matches)


def _systemd_property_words(value: str) -> frozenset[str]:
    # `systemctl show` separates these vectors with spaces, while unit-name
    # escapes such as the literal `\x2d` must survive parsing unchanged.
    words = value.split()
    if any(not word for word in words) or len(words) != len(set(words)):
        raise Refused("effective systemd list property contains an empty or duplicate item")
    return frozenset(words)


def _unescape_mountinfo_field(value: str) -> str:
    escapes = {"040": " ", "011": "\t", "012": "\n", "134": "\\"}
    output = []
    index = 0
    while index < len(value):
        if value[index] != "\\":
            output.append(value[index])
            index += 1
            continue
        code = value[index + 1:index + 4]
        if len(code) != 3 or code not in escapes:
            raise Refused("host mount table contains an unknown path escape")
        output.append(escapes[code])
        index += 4
    return "".join(output)


def _parse_mountinfo_mountpoints(payload: bytes) -> frozenset[str]:
    if not payload or len(payload) > MAX_MOUNTINFO_BYTES:
        raise Refused("host mount table is unavailable or exceeds its fixed bound")
    try:
        lines = payload.decode("ascii").splitlines()
    except UnicodeError as error:
        raise Refused("host mount table is not ASCII") from error
    if not lines:
        raise Refused("host mount table is empty")
    mountpoints = set()
    for line in lines:
        before, separator, after = line.partition(" - ")
        fields = before.split()
        if (not separator or len(fields) < 6 or len(after.split()) < 3
                or not fields[0].isdigit() or not fields[1].isdigit()):
            raise Refused("host mount table contains a malformed row")
        path = _unescape_mountinfo_field(fields[4])
        if (not path.startswith("/") or "\x00" in path
                or os.path.normpath(path) != path):
            raise Refused("host mount table contains a non-canonical mount path")
        mountpoints.add(path)
    return frozenset(mountpoints)


def _manager_mount_namespace() -> str:
    try:
        namespace = os.readlink("/proc/1/ns/mnt")
    except OSError as error:
        raise Refused("host systemd mount namespace identity is unavailable") from error
    if re.fullmatch(MANAGER_MOUNTINFO_NAMESPACE_PATTERN, namespace) is None:
        raise Refused("host systemd mount namespace identity is malformed")
    return namespace


def _read_current_manager_mountinfo() -> bytes:
    try:
        fd = os.open(MANAGER_MOUNTINFO_PATH,
                     os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError as error:
        raise Refused("host systemd mount table is unavailable") from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise Refused("host systemd mount table has an unexpected file type")
        payload = bytearray()
        while block := os.read(fd, min(65536, MAX_MOUNTINFO_BYTES + 1 - len(payload))):
            payload.extend(block)
            if len(payload) > MAX_MOUNTINFO_BYTES:
                raise Refused("host systemd mount table exceeds its fixed bound")
    except OSError as error:
        raise Refused("host systemd mount table could not be read") from error
    finally:
        os.close(fd)

    raw = bytes(payload)
    _parse_mountinfo_mountpoints(raw)
    return raw


def _capture_manager_mount_snapshot() -> ManagerMountSnapshot:
    """Capture PID 1's manager mount table before diagnostic units are loaded."""
    before = _manager_mount_namespace()
    raw = _read_current_manager_mountinfo()
    after = _manager_mount_namespace()
    if before != after:
        raise Refused("host systemd mount namespace changed during snapshot capture")
    mountpoints = _parse_mountinfo_mountpoints(raw)
    return ManagerMountSnapshot(
        namespace=before, mountinfo=raw,
        sha256=hashlib.sha256(raw).hexdigest(), mountpoints=mountpoints)


def _load_manager_mount_snapshot(evidence_dir: pathlib.Path, *,
                                 expected_sha256: str,
                                 expected_namespace: str) -> ManagerMountSnapshot:
    if (re.fullmatch(r"[0-9a-f]{64}", expected_sha256) is None
            or re.fullmatch(MANAGER_MOUNTINFO_NAMESPACE_PATTERN,
                            expected_namespace) is None):
        raise Refused("manager mount snapshot identity is malformed")
    raw = _read_private_file(
        evidence_dir / MANAGER_MOUNTINFO_NAME, max_bytes=MAX_MOUNTINFO_BYTES)
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise Refused("manager mount snapshot differs from its pinned digest")
    before = _manager_mount_namespace()
    if before != expected_namespace:
        raise Refused("host systemd mount namespace differs from its pinned identity")
    current = _read_current_manager_mountinfo()
    after = _manager_mount_namespace()
    if before != after:
        raise Refused("host systemd mount namespace changed while verifying its snapshot")
    if current != raw or hashlib.sha256(current).hexdigest() != expected_sha256:
        raise Refused("current manager mount table differs from its pinned snapshot")
    return ManagerMountSnapshot(
        namespace=before, mountinfo=raw, sha256=expected_sha256,
        mountpoints=_parse_mountinfo_mountpoints(raw))


def _systemd_mount_unit(path: str) -> str:
    if path == "/":
        return "-.mount"
    if not path.startswith("/") or os.path.normpath(path) != path:
        raise Refused("systemd mount dependency path is not canonical")
    encoded = []
    for index, character in enumerate(path[1:]):
        if character == "/":
            encoded.append("-")
        elif character == "-" or character == "\\" or not (
                character.isascii() and (character.isalnum() or character in "_:.")
        ):
            encoded.extend(f"\\x{byte:02x}" for byte in character.encode("utf-8"))
        elif index == 0 and character == ".":
            encoded.append("\\x2e")
        else:
            encoded.append(character)
    return "".join(encoded) + ".mount"


def _mount_units_for_paths(paths: frozenset[str], mountpoints: frozenset[str]) -> set[str]:
    units = set()
    for path in paths:
        prefixes = ["/"]
        current = ""
        for component in path.strip("/").split("/"):
            current += "/" + component
            prefixes.append(current)
        units.update(_systemd_mount_unit(prefix) for prefix in prefixes
                     if prefix in mountpoints)
    return units


def _possible_mount_units_for_paths(paths: frozenset[str]) -> frozenset[str]:
    """All mount-unit names systemd 255 may inspect for RequiresMountsFor paths."""
    units = set()
    for path in paths:
        if not path.startswith("/") or os.path.normpath(path) != path:
            raise Refused("systemd mount dependency path is not canonical")
        prefixes = ["/"]
        current = ""
        for component in path.strip("/").split("/"):
            if not component:
                continue
            current += "/" + component
            prefixes.append(current)
        units.update(_systemd_mount_unit(prefix) for prefix in prefixes)
    return frozenset(units)


def _expected_unit_dependencies(vm_unit: str, *, runtime_name: str, production: bool,
                                unit_source: bytes) -> dict[str, frozenset[str]]:
    """Return source-known edges and stable v255 defaults, excluding mount edges."""
    mount_paths = frozenset({"/var/tmp", f"/run/{runtime_name}"})
    source = _unit_directives(unit_source, wanted_section="Unit")
    source_relations = {
        key: frozenset(
            item for value in source.get(key, []) for item in shlex.split(value))
        for key in SOURCE_RELATION_PROPERTIES
    }
    expected = {key: frozenset() for key in UNIT_DEPENDENCY_PROPERTIES}
    expected.update({
        "RequiresMountsFor": mount_paths,
        "Requires": STATIC_UNIT_DEPENDENCIES["Requires"] | source_relations["Requires"],
        "Wants": STATIC_UNIT_DEPENDENCIES["Wants"] | source_relations["Wants"],
        "After": STATIC_UNIT_DEPENDENCIES["After"] | source_relations["After"],
        "Before": STATIC_UNIT_DEPENDENCIES["Before"] | source_relations["Before"],
        "PartOf": source_relations["PartOf"],
        "Conflicts": STATIC_UNIT_DEPENDENCIES["Conflicts"] | source_relations["Conflicts"],
        # Slice=system.slice is reflected by the cgroup Slice property. SliceOf
        # is a separate dependency relation and is empty for an ordinary service.
        "SliceOf": frozenset(),
    })
    for key in SOURCE_RELATION_PROPERTIES - {
            "Requires", "Wants", "After", "Before", "PartOf", "Conflicts"}:
        expected[key] = source_relations[key]
    if production:
        expected["RequiredBy"] = frozenset({vm_unit})
        expected["BoundBy"] = frozenset({vm_unit})
    return expected


def _validate_unit_dependencies(properties: dict[str, str], *, vm_unit: str,
                                runtime_name: str, production: bool,
                                unit_source: bytes) -> None:
    if (properties.get("Following") != ""
            or properties.get("DefaultDependencies") != "yes"
            or properties.get("Transient") != "no"):
        raise Refused("effective unit alias or default-dependency identity is unexpected")
    unit_id = properties.get("Id")
    if _systemd_property_words(properties.get("Names", "")) != frozenset({unit_id}):
        raise Refused("effective systemd unit has an unexpected alias")
    expected = _expected_unit_dependencies(
        vm_unit, runtime_name=runtime_name, production=production, unit_source=unit_source)
    possible_mount_units = _possible_mount_units_for_paths(expected["RequiresMountsFor"])
    for key, wanted in expected.items():
        observed = _systemd_property_words(properties.get(key, ""))
        if key in {"Requires", "After"}:
            # systemd 255 may add only mount units corresponding to ancestors
            # of these exact paths. Their presence is not inferred from a
            # manager mountinfo snapshot because the service has its own mount
            # namespace while these properties are queried.
            if (not wanted <= observed
                    or not observed - wanted <= possible_mount_units):
                raise Refused("effective mount dependency edges exceed source-derived path candidates")
            continue
        if observed != wanted:
            raise Refused(
                "effective systemd dependency properties differ from source-known/static vectors")
    if any(_systemd_property_words(properties[key])
           for key in START_OR_STOP_TRIGGER_PROPERTIES):
        raise Refused("effective systemd unit has a start/stop-triggering relationship")


def _assert_dependency_prerequisites(properties: dict[str, str]) -> None:
    """Refuse if starting this exact unit could activate or stop another unit."""
    activating = set()
    for key in ("Requires", "Requisite", "Wants", "BindsTo", "Upholds", "After"):
        activating.update(_systemd_property_words(properties[key]))
    conflicts = _systemd_property_words(properties["Conflicts"])
    for unit in sorted(activating):
        if (_diagnostic_systemd_state(unit) != "active"
                or _diagnostic_has_pending_job(unit)):
            raise Refused("a required or ordered systemd dependency is not already active and job-free")
    for unit in sorted(conflicts):
        if (_diagnostic_systemd_state(unit) != "inactive"
                or _diagnostic_has_pending_job(unit)):
            raise Refused("a systemd conflict target is active or has a pending job")


def validate_effective_properties(production: dict[str, str], observed: dict[str, str], *,
                                  unit: DiagnosticUnit, run_dir: pathlib.Path,
                                  expected_state: str = "active") -> None:
    if set(production) != set(SYSTEMD_PROPERTIES) or set(observed) != set(SYSTEMD_PROPERTIES):
        raise Refused("effective property snapshot is incomplete")
    _assert_unprintable_source_directives_absent(unit.unit_bytes, unit.dropin_bytes)
    _validate_diagnostic_loaded_identity(observed, unit)
    expected_tunable = "yes" if unit.variant == "A" else "no"
    # Description includes the selected profile (not the random run token).
    diagnostic_text = unit.unit_bytes.decode("ascii")
    description = next(line.partition("=")[2] for line in diagnostic_text.splitlines()
                       if line.startswith("Description="))
    if observed["Description"] != description or observed["Id"] != unit.unit_name:
        raise Refused("effective diagnostic unit identity differs from its private source")
    if (observed["Type"] != "oneshot" or observed["NotifyAccess"] not in ("", "none")
            or observed["ProtectKernelTunables"] != expected_tunable
            or observed["RuntimeDirectory"] != unit.runtime_name
            or observed["RuntimeDirectoryMode"] not in ("0700", "700")
            or observed["RemainAfterExit"] not in ("yes", "true")
            or observed["ExecStartPost"] not in ("", "[]")
            or str(run_dir) not in observed["ReadWritePaths"]):
        raise Refused("effective diagnostic service properties differ from the approved template")
    _validate_effective_command(
        observed["ExecStart"], _generated_argv(unit.unit_bytes, "ExecStart"), extended=False)
    _validate_effective_command(
        observed["ExecStartEx"], _generated_argv(unit.unit_bytes, "ExecStart"), extended=True)
    _validate_effective_command(observed["ExecStartPost"], None, extended=False)
    _validate_effective_command(observed["ExecStartPostEx"], None, extended=True)
    for key in ("ExecCondition", "ExecStartPre", "ExecReload", "ExecStop", "ExecStopPost"):
        _validate_effective_command(observed[key], None, extended=False)
        _validate_effective_command(observed[key + "Ex"], None, extended=True)
    if (_parse_duration_usec(observed["TimeoutAbortUSec"])
            != _parse_duration_usec(observed["TimeoutStopUSec"])):
        raise Refused("diagnostic TimeoutAbortUSec does not inherit its stop timeout")
    expected_rw = production["ReadWritePaths"]
    profile_staging = next((part for part in expected_rw.split()
                            if part.startswith("/run/") and part.endswith("-staging")), None)
    if profile_staging is None:
        raise Refused("production write-path property has no unique generated staging path")
    expected_rw = expected_rw.replace(profile_staging, str(unit.runtime_path), 1)
    expected_rw += (" " if expected_rw else "") + str(run_dir)
    if observed["ReadWritePaths"] != expected_rw:
        raise Refused("effective diagnostic write paths differ from generated substitutions")
    for key in ("TimeoutStartUSec", "TimeoutStopUSec"):
        value = _parse_duration_usec(observed[key])
        limits = {"TimeoutStartUSec": DIAGNOSTIC_START_SECONDS * 1_000_000,
                  "TimeoutStopUSec": DIAGNOSTIC_STOP_SECONDS * 1_000_000}
        if value is None or value <= 0 or value > limits[key]:
            raise Refused("effective diagnostic runtime bound is missing or too large")
    expected_substates = {
        "active": "exited", "inactive": "dead", "activating": "start",
    }
    expected_substate = expected_substates.get(expected_state)
    if expected_substate is None:
        raise Refused("diagnostic unit state expectation is invalid")
    if (observed["ActiveState"] != expected_state
            or observed["SubState"] != expected_substate):
        raise Refused("diagnostic unit is not in its expected systemd state")

    for key in SYSTEMD_PROPERTIES:
        if key in AUTHORIZED_PROPERTY_SUBSTITUTIONS or key in VOLATILE_PROPERTIES:
            continue
        if key in UNIT_DEPENDENCY_PROPERTIES or key in {"Names", "Following", "DefaultDependencies", "Transient"}:
            continue
        if observed[key] != production[key]:
            raise Refused("an effective systemd property differs outside the explicit allowlist")
    _validate_unit_dependencies(
        observed, vm_unit=_diagnostic_vm_unit(unit), runtime_name=unit.runtime_name,
        production=False, unit_source=unit.unit_bytes)


def _unit_directives(payload: bytes, *, wanted_section: str = "Service") -> dict[str, list[str]]:
    try:
        text = payload.decode("ascii")
    except UnicodeError as error:
        raise Refused("generated unit text is not ASCII") from error
    section = ""
    directives: dict[str, list[str]] = {}
    for line in text.splitlines():
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
        elif section == wanted_section and "=" in line:
            key, _separator, value = line.partition("=")
            directives.setdefault(key, []).append(value)
    return directives


def _assert_unprintable_source_directives_absent(*sources: bytes) -> None:
    """Use exact v255 unit source for properties systemctl cannot text-serialize."""
    for payload in sources:
        directives = _unit_directives(payload, wanted_section="Service")
        if UNPRINTABLE_SOURCE_DIRECTIVES.intersection(directives):
            raise Refused("a systemd 255 unprintable property is configured in unit source")


def _generated_argv(payload: bytes, directive: str) -> list[str]:
    values = _unit_directives(payload).get(directive, [])
    if len(values) != 1:
        raise Refused("generated service command is missing or repeated")
    try:
        argv = shlex.split(values[0], posix=True)
    except ValueError as error:
        raise Refused("generated service command is malformed") from error
    if not argv or any(not item or any(char.isspace() for char in item) for item in argv):
        raise Refused("generated service command has an ambiguous argument")
    if argv[0][0] in "-+!:@|":
        raise Refused("generated service command uses an unapproved systemd prefix flag")
    return argv


def _effective_command(value: str, *, extended: bool) -> tuple[str, str] | None:
    if value in ("", "[]"):
        return None
    middle = (r"flags=(?P<flags>[^;{}]*)" if extended
              else r"ignore_errors=(?P<ignore>[^ ;{}]+)")
    match = re.fullmatch(
        r"\{\s*path=(?P<path>/[^ ;{}]+)\s*;\s*argv\[\]=(?P<argv>.*?)\s*;\s*"
        + middle + r"\s*;\s*"
        r"start_time=(?P<start>\[[^\]\r\n{};]+\])\s*;\s*"
        r"stop_time=(?P<stop>\[[^\]\r\n{};]+\])\s*;\s*"
        r"pid=(?P<pid>[0-9]+)\s*;\s*"
        r"code=(?P<code>\(null\)|exited|killed|dumped|failed|terminated)\s*;\s*"
        r"status=(?P<status>[0-9]+(?:/[A-Za-z0-9_+-]*)?)\s*\}",
        value)
    if (match is None
            or not extended and match.group("ignore") != "no"
            or extended and match.group("flags").strip()
            or (match.group("code") == "exited") != ("/" not in match.group("status"))
            or (match.group("argv") != match.group("path")
                and not match.group("argv").startswith(match.group("path") + " "))):
        raise Refused("effective systemd command is malformed")
    return match.group("path"), match.group("argv")


def _effective_argv(value: str) -> tuple[str, str] | None:
    return _effective_command(value, extended=False)


def _effective_argv_ex(value: str) -> tuple[str, str] | None:
    return _effective_command(value, extended=True)


def _validate_effective_command(value: str, expected: list[str] | None, *,
                                extended: bool) -> None:
    observed = _effective_command(value, extended=extended)
    if expected is None:
        if observed is not None:
            raise Refused("an unexpected effective systemd service hook is configured")
        return
    if observed != (expected[0], " ".join(expected)):
        raise Refused("effective systemd command differs from its generated argv")


def _diagnostic_vm_unit(unit: DiagnosticUnit) -> str:
    directives = _unit_directives(unit.unit_bytes, wanted_section="Unit")
    part_of = directives.get("PartOf", [])
    before = directives.get("Before", [])
    if len(part_of) != 1 or len(before) != 1 or part_of[0] != before[0]:
        raise Refused("generated diagnostic unit has an unexpected profile relationship")
    return part_of[0]


def _validate_effective_argv(value: str, expected: list[str] | None) -> None:
    _validate_effective_command(value, expected, extended=False)


def validate_production_effective_properties(properties: dict[str, str], *,
                                             production_unit: bytes, dropin: bytes,
                                             instance,
                                             ) -> None:
    """Anchor the diagnostic baseline to the generated unit and bind shape."""
    _assert_unprintable_source_directives_absent(production_unit, dropin)
    _validate_production_loaded_identity(
        properties, production_unit=production_unit, dropin=dropin, instance=instance)
    directives = _unit_directives(production_unit)
    expected_directives = {
        "Type": "Type", "NotifyAccess": "NotifyAccess", "NoNewPrivileges": "NoNewPrivileges",
        "CapabilityBoundingSet": "CapabilityBoundingSet", "PrivateTmp": "PrivateTmp",
        "ProtectHome": "ProtectHome", "ProtectSystem": "ProtectSystem",
        "ProtectKernelTunables": "ProtectKernelTunables",
        "ProtectKernelModules": "ProtectKernelModules",
        "ProtectControlGroups": "ProtectControlGroups", "RestrictSUIDSGID": "RestrictSUIDSGID",
        "LockPersonality": "LockPersonality", "RestrictAddressFamilies": "RestrictAddressFamilies",
        "DevicePolicy": "DevicePolicy", "DeviceAllow": "DeviceAllow", "UMask": "UMask",
        "RuntimeDirectory": "RuntimeDirectory", "RuntimeDirectoryMode": "RuntimeDirectoryMode",
        "ReadWritePaths": "ReadWritePaths", "Restart": "Restart", "KillMode": "KillMode",
        "SendSIGKILL": "SendSIGKILL", "TimeoutStartSec": "TimeoutStartUSec",
        "TimeoutStopSec": "TimeoutStopUSec",
    }
    for directive, prop in expected_directives.items():
        values = directives.get(directive, [])
        if len(values) != 1:
            raise Refused("generated production service directive is missing or repeated")
        expected = values[0]
        actual = properties[prop]
        if prop in ("TimeoutStartUSec", "TimeoutStopUSec"):
            if _parse_duration_usec(actual) != _parse_duration_usec(expected):
                raise Refused("effective production service timeout differs from its generated unit")
        elif prop == "CapabilityBoundingSet":
            if {item.upper() for item in actual.split()} != {
                    item.upper() for item in expected.split()}:
                raise Refused("effective production capability set differs from its generated unit")
        elif actual != expected:
            raise Refused("effective production service property differs from its generated unit")

    if (properties["Id"] != instance.workspace_unit
            or properties["Type"] != "notify"
            or properties["NotifyAccess"] != "all"
            or properties["ProtectKernelTunables"] != "yes"):
        raise Refused("effective production unit identity or policy differs from its generation")
    description = next((line.partition("=")[2] for line in production_unit.decode("ascii").splitlines()
                        if line.startswith("Description=")), None)
    if properties["Description"] != description:
        raise Refused("effective production description differs from its generated unit")
    if properties["ActiveState"] != "inactive" or properties["SubState"] != "dead":
        raise Refused("production workspace service is not stopped for diagnosis")

    # The generated production workspace unit intentionally has no alternate
    # root, environment, identity, or path policy.  Check those effective
    # settings explicitly rather than allowing a manager/default drop-in to
    # silently change the execution context.
    empty_properties = (
        "User", "Group", "SupplementaryGroups", "PAMName", "RootDirectory", "RootImage",
        "RootHash", "RootHashPath", "RootHashSignature",
        "RootHashSignaturePath", "RootVerity",
        "ExtensionDirectories", "ExtensionImages", "MountImages", "WorkingDirectory",
        "Environment", "EnvironmentFiles", "PassEnvironment", "UnsetEnvironment",
        "ExecSearchPath", "ImportCredential", "AmbientCapabilities",
        "NetworkNamespacePath", "IPCNamespacePath", "ExecPaths", "NoExecPaths",
        "BindReadOnlyPaths", "TemporaryFileSystem", "ReadOnlyPaths", "InaccessiblePaths",
        "StateDirectory", "CacheDirectory", "LogsDirectory", "ConfigurationDirectory",
        "RuntimeDirectorySymlink", "StateDirectorySymlink", "CacheDirectorySymlink",
        "LogsDirectorySymlink", "LogNamespace", "SystemCallArchitectures", "IPAddressAllow",
        "IPAddressDeny", "SocketBindAllow", "SocketBindDeny", "AppArmorProfile",
        "SELinuxContext", "SmackProcessLabel",
    )
    if any(properties[key] for key in empty_properties):
        raise Refused("effective production execution or sandbox properties are unexplained")
    expected_defaults = {
        "DynamicUser": "no", "SetLoginEnvironment": "no", "RootEphemeral": "no",
        "RootDirectoryStartOnly": "no", "PrivateDevices": "no",
        "PrivateNetwork": "no", "PrivateUsers": "no", "PrivateMounts": "no",
        "PrivateIPC": "no", "MountAPIVFS": "no", "RemoveIPC": "no",
        "ProtectKernelLogs": "no", "ProtectHostname": "no", "ProtectClock": "no",
        "RestrictRealtime": "no", "MemoryDenyWriteExecute": "no",
        "RemainAfterExit": "no", "RuntimeMaxUSec": "infinity", "SecureBits": "0",
        "RestartMode": "normal", "ExitType": "main",
        "KillSignal": "SIGTERM", "RestartKillSignal": "SIGTERM", "FinalKillSignal": "SIGKILL",
        "SendSIGHUP": "no", "OOMPolicy": "stop", "KeyringMode": "private",
        "MountFlags": "shared", "StandardInput": "null", "StandardOutput": "journal",
        "StandardError": "inherit", "SystemCallErrorNumber": "kill",
        "RestrictNamespaces": "no", "ProtectProc": "default",
    }
    if any(properties[key] != value for key, value in expected_defaults.items()):
        raise Refused("effective production service defaults differ from the fixed baseline")
    if (_parse_duration_usec(properties["TimeoutAbortUSec"])
            != _parse_duration_usec(properties["TimeoutStopUSec"])):
        raise Refused("production TimeoutAbortUSec does not inherit its stop timeout")
    if any(properties[key] != "~" for key in (
            "SystemCallFilter", "SystemCallLog", "RestrictFileSystems",
            "RestrictNetworkInterfaces")):
        raise Refused("effective empty structured restriction differs from systemd 255 output")
    if properties["ReadWritePaths"] != directives["ReadWritePaths"][0]:
        raise Refused("effective production write paths differ from the generated unit")
    if properties["RuntimeDirectoryPreserve"] not in ("no", ""):
        raise Refused("effective production runtime-directory preservation is unexpected")
    if properties["ProcSubset"] != "all":
        raise Refused("effective production proc subset differs from the default baseline")
    _validate_unit_dependencies(
        properties, vm_unit=instance.vm_unit,
        runtime_name=properties["RuntimeDirectory"], production=True,
        unit_source=production_unit)
    _validate_effective_command(
        properties["ExecStart"], _generated_argv(production_unit, "ExecStart"), extended=False)
    _validate_effective_command(
        properties["ExecStartEx"], _generated_argv(production_unit, "ExecStart"), extended=True)
    _validate_effective_command(
        properties["ExecStartPost"], _generated_argv(production_unit, "ExecStartPost"),
        extended=False)
    _validate_effective_command(
        properties["ExecStartPostEx"], _generated_argv(production_unit, "ExecStartPost"),
        extended=True)
    for key in ("ExecCondition", "ExecStartPre", "ExecReload", "ExecStop", "ExecStopPost"):
        _validate_effective_command(properties[key], None, extended=False)
        _validate_effective_command(properties[key + "Ex"], None, extended=True)
    dropin_text = dropin.decode("ascii")
    configured_binds = [item for line in dropin_text.splitlines()
                        if line.startswith("BindPaths=")
                        for item in line.partition("=")[2].split()]
    bind_pairs = []
    for configured in configured_binds:
        fields = configured.split(":")
        if len(fields) != 2 or not all(fields):
            raise Refused("generated production bind directive is malformed")
        bind_pairs.append(fields)
    effective_binds = [item.split(":") for item in properties["BindPaths"].split()]
    if (not bind_pairs or effective_binds != [source + ["rbind"] for source in bind_pairs]
            or properties["BindReadOnlyPaths"]):
        raise Refused("effective production bind shape differs from the generated workspace drop-in")


def compare_effective_ab(a: dict[str, str], b: dict[str, str]) -> None:
    if set(a) != set(SYSTEMD_PROPERTIES) or set(b) != set(SYSTEMD_PROPERTIES):
        raise Refused("A/B effective property comparison is incomplete")
    for key in SYSTEMD_PROPERTIES:
        if key in AUTHORIZED_PROPERTY_SUBSTITUTIONS or key in VOLATILE_PROPERTIES:
            continue
        if key in UNIT_DEPENDENCY_PROPERTIES:
            continue
        if a[key] != b[key]:
            raise Refused("A/B effective properties differ outside the single policy comparison")
    for key in UNIT_DEPENDENCY_PROPERTIES - {"RequiresMountsFor"}:
        a_vector = _systemd_property_words(a[key])
        b_vector = _systemd_property_words(b[key])
        if key in {"Requires", "After"}:
            a_runtime_mount = _systemd_mount_unit(f"/run/{a['RuntimeDirectory']}")
            b_runtime_mount = _systemd_mount_unit(f"/run/{b['RuntimeDirectory']}")
            a_vector = frozenset(
                "<diagnostic-runtime-mount>" if item == a_runtime_mount else item
                for item in a_vector)
            b_vector = frozenset(
                "<diagnostic-runtime-mount>" if item == b_runtime_mount else item
                for item in b_vector)
        if a_vector != b_vector:
            raise Refused("A/B effective systemd dependency vectors differ")
    a_mounts = _systemd_property_words(a["RequiresMountsFor"])
    b_mounts = _systemd_property_words(b["RequiresMountsFor"])
    a_runtime_mount = f"/run/{a['RuntimeDirectory']}"
    b_runtime_mount = f"/run/{b['RuntimeDirectory']}"
    if (a_runtime_mount not in a_mounts or b_runtime_mount not in b_mounts
            or a_mounts - {a_runtime_mount} != b_mounts - {b_runtime_mount}):
        raise Refused("A/B mount dependencies differ outside the runtime-directory substitution")
    if a["ProtectKernelTunables"] != "yes" or b["ProtectKernelTunables"] != "no":
        raise Refused("A/B effective ProtectKernelTunables values are not the requested comparison")


def _canonical_digest(value: object) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=True).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


def _valid_proc_id(raw: str) -> int | None:
    if re.fullmatch(r"[0-9]{1,20}", raw) is None:
        return None
    value = int(raw)
    return value if value <= 2**64 - 1 else None


def _parse_id_map(raw: bytes) -> list[list[int]] | None:
    if len(raw) > 4096:
        return None
    rows = []
    for line in raw.decode("ascii", "ignore").splitlines():
        fields = line.split()
        if len(fields) != 3 or any(_valid_proc_id(value) is None for value in fields):
            return None
        values = [int(value) for value in fields]
        if any(value >= 2**32 for value in values):
            return None
        rows.append(values)
    return rows if rows and len(rows) <= 68 else None


def _parse_process_status(raw: bytes) -> dict[str, str | int | None]:
    observed: dict[str, str | int | None] = {field: None for field in STATUS_FIELDS}
    if len(raw) > 64 * 1024:
        return observed
    for line in raw.decode("ascii", "ignore").splitlines():
        key, sep, value = line.partition(":")
        if not sep or key not in STATUS_FIELDS:
            continue
        value = " ".join(value.split())
        if key in CAPABILITY_FIELDS and re.fullmatch(r"[0-9A-Fa-f]{1,32}", value):
            observed[key] = value.lower().zfill(16)
        elif key in ("NoNewPrivs", "Seccomp", "Seccomp_filters") and re.fullmatch(r"[0-9]{1,10}", value):
            number = int(value)
            if (key == "NoNewPrivs" and number in (0, 1)
                    or key == "Seccomp" and number in (0, 1, 2)
                    or key == "Seccomp_filters" and number <= 1_000_000):
                observed[key] = number
    return observed


def _security_label_class(raw: bytes | None) -> str:
    if raw is None or len(raw) > 512:
        return "unavailable"
    value = raw.decode("ascii", "replace").strip()
    if re.fullmatch(r"unconfined(?:\s+\((?:enforce|complain)\))?", value):
        return "unconfined"
    if value.endswith(" (enforce)") and value[:-len(" (enforce)")].strip():
        return "confined-enforce"
    if value.endswith(" (complain)") and value[:-len(" (complain)")].strip():
        return "confined-complain"
    return "confined-unknown"


def _read_proc_file(pid: str, name: str, limit: int) -> tuple[bytes | None, str | None]:
    if pid != "self" or name not in {
            "mountinfo", "status", "uid_map", "gid_map", "attr/current"}:
        return None, "invalid"
    path = pathlib.Path("/proc/self") / name
    try:
        with path.open("rb") as stream:
            payload = stream.read(limit + 1)
    except OSError:
        return None, "unavailable"
    if len(payload) > limit:
        return None, "oversized"
    return payload, None


def _capture_namespace_evidence(workspace) -> tuple[dict[str, Any], bytes | None]:
    evidence: dict[str, Any] = {
        "namespace_links": {}, "uid_map": None, "gid_map": None,
        "security": {"capabilities": {}, "no_new_privs": None,
                      "seccomp": None, "seccomp_filters": None,
                      "security_label_class": "unavailable"},
        "mountinfo": {
            "complete": False, "count": None, "sha256": None,
            "proc_tree_summary": {"state": "unavailable", "reason": "not-captured"},
            "omissions": ["mountinfo unavailable"],
        },
    }
    for name in NAMESPACE_NAMES:
        try:
            value = os.readlink(pathlib.Path("/proc/self/ns") / name)
        except OSError:
            evidence["namespace_links"][name] = None
            continue
        if re.fullmatch(r"[a-z_]+:\[[0-9]{1,20}\]", value):
            evidence["namespace_links"][name] = value
        else:
            evidence["namespace_links"][name] = None

    uid_raw, uid_error = _read_proc_file("self", "uid_map", 4096)
    gid_raw, gid_error = _read_proc_file("self", "gid_map", 4096)
    evidence["uid_map"] = _parse_id_map(uid_raw) if uid_raw is not None else None
    evidence["gid_map"] = _parse_id_map(gid_raw) if gid_raw is not None else None
    status_raw, _status_error = _read_proc_file("self", "status", 64 * 1024)
    status = _parse_process_status(status_raw or b"")
    evidence["security"]["capabilities"] = {
        field: status[field] for field in CAPABILITY_FIELDS}
    evidence["security"]["no_new_privs"] = status["NoNewPrivs"]
    evidence["security"]["seccomp"] = status["Seccomp"]
    evidence["security"]["seccomp_filters"] = status["Seccomp_filters"]
    label, _label_error = _read_proc_file("self", "attr/current", 512)
    evidence["security"]["security_label_class"] = _security_label_class(label)

    mount_raw, mount_error = _read_proc_file("self", "mountinfo", MAX_MOUNTINFO_BYTES)
    if mount_raw:
        try:
            tree = workspace._bootstrap_proc_mount_tree(
                mount_raw.decode("ascii", "replace"), None)
            evidence["mountinfo"] = {
                "complete": True,
                "count": len(mount_raw.splitlines()),
                "sha256": hashlib.sha256(mount_raw).hexdigest(),
                "proc_tree_summary": tree,
                "omissions": ([f"{tree.get('omitted_entries', 0)} proc-tree entries omitted"]
                              if isinstance(tree, dict) and tree.get("state") == "available"
                              and tree.get("omitted_entries", 0) else []),
            }
        except (OSError, Refused, ValueError):
            evidence["mountinfo"] = {
                "complete": True,
                "count": len(mount_raw.splitlines()),
                "sha256": hashlib.sha256(mount_raw).hexdigest(),
                "proc_tree_summary": {"state": "unavailable", "reason": "malformed"},
                "omissions": ["proc-tree projection unavailable"],
            }
    else:
        mount_raw = None
    if mount_raw is None and mount_error == "oversized":
        evidence["mountinfo"]["proc_tree_summary"] = {
            "state": "unavailable", "reason": "oversized"}
        evidence["mountinfo"]["omissions"] = ["complete mountinfo exceeded fixed bound"]
    elif mount_raw is None:
        evidence["mountinfo"]["proc_tree_summary"] = {
            "state": "unavailable", "reason": "read-failed"}
        evidence["mountinfo"]["omissions"] = ["complete mountinfo could not be read"]
    if uid_error or gid_error:
        evidence["map_omissions"] = ["uid/gid map unavailable"]
    return evidence, mount_raw


def _safe_stage(raw: object) -> str:
    return raw if isinstance(raw, str) and raw in SAFE_STAGES else "wrapper-protocol"


def _safe_operation(raw: object) -> str:
    return raw if isinstance(raw, str) and raw in SAFE_OPERATIONS else "unknown"


def _failure_record(error: BaseException, *, default_stage: str,
                    default_operation: str = "unknown") -> dict[str, Any]:
    # Capture the production syscall errno as the first operation, before any
    # evidence reads, JSON encoding, or process cleanup can overwrite it.
    error_number = getattr(error, "failure_errno", None)
    if type(error_number) is not int and isinstance(error, OSError):
        error_number = error.errno
    if type(error_number) is not int or not 0 < error_number < 65536:
        error_number = None
    raw_stage = getattr(error, "stage", default_stage)
    raw_operation = getattr(error, "operation", default_operation)
    stage = _safe_stage(raw_stage)
    operation = _safe_operation(raw_operation)
    attempt = ("mount-failed" if stage == "mount-readonly-procfs" and operation == "mount"
               else "other-failure")
    return {"attempt_status": attempt, "stage": stage, "syscall": operation,
            "errno": error_number,
            "errno_name": errno.errorcode.get(error_number) if error_number else None,
            "started_unix_ns": None, "ended_unix_ns": None}


def _attempt_final_root(workspace, operations) -> dict[str, Any]:
    started = time.time_ns()
    try:
        workspace._prepare_final_root(
            operations, order=workspace.BootstrapOrder.PRODUCTION, prepared_proc=None)
    except BaseException as error:  # noqa: BLE001 - preserve errno and terminate PID1 cleanly
        # _failure_record snapshots failure_errno before evidence collection.
        record = _failure_record(error, default_stage="mount-verification",
                                 default_operation="verify-restricted-proc")
        record["started_unix_ns"] = started
        record["ended_unix_ns"] = time.time_ns()
        return record
    ended = time.time_ns()
    return {"attempt_status": "mounted-and-verified",
            "stage": "mount-readonly-procfs", "syscall": "mount", "errno": None,
            "errno_name": None, "started_unix_ns": started, "ended_unix_ns": ended}


def _write_all(fd: int, payload: bytes) -> None:
    view = memoryview(payload)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError(errno.EIO, "short diagnostic pipe write")
        view = view[written:]


def _write_line(fd: int, payload: bytes) -> None:
    if len(payload) > MAX_PIPE_LINE or b"\n" in payload:
        raise Refused("diagnostic wrapper packet exceeds its fixed bound")
    _write_all(fd, payload + b"\n")


def _write_json_line(fd: int, value: dict[str, Any]) -> None:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")
    _write_line(fd, payload)


def _read_line(fd: int, deadline: float | None) -> bytes:
    data = bytearray()
    while len(data) <= MAX_PIPE_LINE:
        remaining = None if deadline is None else deadline - time.monotonic()
        if remaining is not None and remaining <= 0:
            raise TimeoutError("diagnostic wrapper timed out")
        readable, _, _ = select.select([fd], [], [], remaining)
        if not readable:
            raise TimeoutError("diagnostic wrapper timed out")
        block = os.read(fd, min(1024, MAX_PIPE_LINE + 1 - len(data)))
        if not block:
            return bytes(data)
        newline = block.find(b"\n")
        if newline >= 0:
            data.extend(block[:newline])
            if newline != len(block) - 1:
                raise Refused("diagnostic wrapper packet has trailing bytes")
            return bytes(data)
        data.extend(block)
    raise Refused("diagnostic wrapper packet exceeds its fixed bound")


def _read_exact(fd: int, length: int, deadline: float) -> bytes:
    if type(length) is not int or length < 0 or length > MAX_MOUNTINFO_BYTES:
        raise Refused("namespace evidence packet length is outside its fixed bound")
    data = bytearray()
    while len(data) < length:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("namespace evidence packet timed out")
        readable, _, _ = select.select([fd], [], [], remaining)
        if not readable:
            raise TimeoutError("namespace evidence packet timed out")
        block = os.read(fd, min(65536, length - len(data)))
        if not block:
            raise Refused("namespace evidence packet ended early")
        data.extend(block)
    return bytes(data)


def _write_namespace_evidence_packet(fd: int, evidence: dict[str, Any],
                                     mountinfo: bytes | None) -> None:
    metadata = json.dumps(evidence, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True).encode("ascii")
    if (not metadata or len(metadata) > MAX_ATTEMPT_BYTES
            or mountinfo is not None and len(mountinfo) > MAX_MOUNTINFO_BYTES):
        raise Refused("namespace evidence packet exceeds its fixed bound")
    raw_length = 0 if mountinfo is None else len(mountinfo)
    _write_all(fd, len(metadata).to_bytes(4, "big"))
    _write_all(fd, metadata)
    _write_all(fd, raw_length.to_bytes(8, "big"))
    if mountinfo:
        _write_all(fd, mountinfo)


def _read_namespace_evidence_packet(fd: int, deadline: float
                                    ) -> tuple[dict[str, Any], bytes | None]:
    metadata_length = int.from_bytes(_read_exact(fd, 4, deadline), "big")
    if not 0 < metadata_length <= MAX_ATTEMPT_BYTES:
        raise Refused("namespace evidence metadata length is outside its fixed bound")
    evidence = _parse_wrapper_json(
        _read_exact(fd, metadata_length, deadline), max_bytes=MAX_ATTEMPT_BYTES)
    raw_length = int.from_bytes(_read_exact(fd, 8, deadline), "big")
    if raw_length > MAX_MOUNTINFO_BYTES:
        raise Refused("raw mountinfo packet exceeds its fixed bound")
    mountinfo = _read_exact(fd, raw_length, deadline) if raw_length else None
    return evidence, mountinfo


def _retain_received_mountinfo(evidence: dict[str, Any], mountinfo: bytes | None,
                               evidence_dir: pathlib.Path) -> None:
    summary = evidence.get("mountinfo")
    if type(summary) is not dict:
        raise Refused("PID1 mountinfo summary is malformed")
    if mountinfo is None:
        if summary.get("complete"):
            raise Refused("complete mountinfo summary has no corresponding private raw data")
        return
    if (not summary.get("complete")
            or summary.get("count") != len(mountinfo.splitlines())
            or summary.get("sha256") != hashlib.sha256(mountinfo).hexdigest()):
        raise Refused("PID1 mountinfo summary differs from its raw packet")
    try:
        _write_private_file(evidence_dir / "proc-mountinfo.raw", mountinfo)
    except (OSError, Refused):
        evidence["mountinfo"] = {
            "complete": False, "count": None, "sha256": None,
            "proc_tree_summary": {
                "state": "unavailable", "reason": "evidence-write-failed"},
            "omissions": ["mountinfo evidence could not be retained"],
        }


def _write_parent_maps(workspace, pid: int, maps) -> None:
    if type(pid) is not int or pid <= 1 or pid > 2**31 - 1:
        raise Refused("namespace map target identity is invalid")
    workspace._write_and_verify_namespace_maps(pathlib.Path("/proc") / str(pid), maps)


def _parse_wrapper_json(payload: bytes, *, max_bytes: int = MAX_PIPE_LINE) -> dict[str, Any]:
    if not payload or len(payload) > max_bytes:
        raise Refused("diagnostic wrapper packet is unavailable")
    try:
        value = json.loads(payload, object_pairs_hook=_reject_duplicate_pairs)
    except (UnicodeError, json.JSONDecodeError, Refused) as error:
        raise Refused("diagnostic wrapper packet is malformed") from error
    if type(value) is not dict:
        raise Refused("diagnostic wrapper packet is not an object")
    return value


def _send_pidfd_signal(pidfd: int, signum: int) -> None:
    sender = getattr(signal, "pidfd_send_signal", None)
    if sender is None:
        raise Refused("pidfd signal support is unavailable for exact child cleanup")
    try:
        sender(pidfd, signum, None, 0)
    except ProcessLookupError:
        pass
    except OSError as error:
        if error.errno != errno.ESRCH:
            raise Refused("pinned diagnostic child could not be terminated") from error


def _pidfd_is_alive(pidfd: int) -> bool:
    poller = select.poll()
    poller.register(pidfd, select.POLLIN | select.POLLHUP | select.POLLERR)
    return not bool(poller.poll(0))


def _wait_direct_child(pid: int, deadline: float) -> int:
    while time.monotonic() < deadline:
        try:
            waited, status = os.waitpid(pid, os.WNOHANG)
        except InterruptedError:
            continue
        except ChildProcessError:
            raise Refused("diagnostic wrapper lost direct-child reap ownership")
        if waited == pid:
            return status
        time.sleep(min(0.01, max(0.0, deadline - time.monotonic())))
    raise TimeoutError("diagnostic intermediate did not exit within its bound")


def _reap_after_parent_release(pid: int, release_fd: int) -> bool:
    """Keep PID allocation pinned until evidence is complete or explicitly aborted."""
    try:
        release = _read_line(release_fd, None)
    except BaseException:  # noqa: BLE001 - an absent/malformed parent release means abort
        release = b"A"
    if release != b"E":
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    deadline = time.monotonic() + 2.0
    try:
        _wait_direct_child(pid, deadline)
    except TimeoutError:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            _wait_direct_child(pid, time.monotonic() + 2.0)
        except (TimeoutError, Refused):
            return False
    except Refused:
        return False
    return release == b"E"


def _intermediate_main(workspace, maps, pipe_fds: dict[str, int]) -> None:
    keep = {pipe_fds[name] for name in (
        "map_ready_w", "map_release_r", "pid_notice_w", "outcome_w", "ack_r",
        "namespace_evidence_w", "reap_release_r")}
    for name, fd in pipe_fds.items():
        if fd not in keep:
            try:
                os.close(fd)
            except OSError:
                pass
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    operations = workspace.BootstrapOperations()

    def await_parent_maps() -> None:
        _write_line(pipe_fds["map_ready_w"], b"U")
        if _read_line(pipe_fds["map_release_r"], time.monotonic() + MAP_HANDSHAKE_SECONDS) != b"M":
            raise Refused("parent namespace map release is malformed")

    try:
        workspace._production_namespace_recipe(operations, await_parent_maps)
    except BaseException as error:  # noqa: BLE001 - contain namespace-child failures
        record = _failure_record(error, default_stage="namespace-recipe")
        record["attempt_status"] = "not-reached"
        try:
            _write_json_line(pipe_fds["pid_notice_w"], {"kind": "failure", "record": record})
        finally:
            os._exit(1)

    try:
        pid1 = os.fork()
    except BaseException as error:  # noqa: BLE001 - contain fork failure in the child
        record = _failure_record(error, default_stage="pid1-fork", default_operation="fork")
        record["attempt_status"] = "not-reached"
        try:
            _write_json_line(pipe_fds["pid_notice_w"], {"kind": "failure", "record": record})
        finally:
            os._exit(1)
    if pid1 == 0:
        for name in ("map_ready_w", "map_release_r", "pid_notice_w", "outcome_r",
                     "ack_w", "namespace_evidence_r", "reap_release_r"):
            try:
                os.close(pipe_fds[name])
            except OSError:
                pass
        record = _attempt_final_root(workspace, operations)
        try:
            evidence, mountinfo = _capture_namespace_evidence(workspace)
            _write_json_line(pipe_fds["outcome_w"], record)
            _write_namespace_evidence_packet(
                pipe_fds["namespace_evidence_w"], evidence, mountinfo)
            # The parent retains reap ownership and the systemd runtime bound
            # controls the wait; PID1 must not disappear during evidence reads.
            if _read_line(pipe_fds["ack_r"], None) != b"X":
                os._exit(2)
        except BaseException:  # noqa: BLE001 - PID1 must not leak a traceback to journald
            os._exit(2)
        os._exit(0)

    for name in ("map_ready_w", "map_release_r", "outcome_w", "ack_r",
                 "namespace_evidence_w"):
        try:
            os.close(pipe_fds[name])
        except OSError:
            pass
    try:
        _write_json_line(pipe_fds["pid_notice_w"], {"kind": "pid1", "pid": pid1})
        if _reap_after_parent_release(pid1, pipe_fds["reap_release_r"]):
            os._exit(0)
        os._exit(1)
    except BaseException:  # noqa: BLE001 - intermediate owns exact child reap
        os._exit(1)


def _new_pipes() -> dict[str, int]:
    result: dict[str, int] = {}
    for name in ("map_ready", "map_release", "pid_notice", "outcome", "ack",
                 "namespace_evidence", "reap_release"):
        rfd, wfd = os.pipe2(os.O_CLOEXEC)
        result[f"{name}_r"] = rfd
        result[f"{name}_w"] = wfd
    return result


def _close_pipe_fds(pipe_fds: dict[str, int], keep: set[int]) -> None:
    for fd in set(pipe_fds.values()) - keep:
        try:
            os.close(fd)
        except OSError:
            pass


def _run_production_wrapper(workspace, maps, evidence_dir: pathlib.Path) -> tuple[dict[str, Any], dict[str, Any]]:
    pipe_fds = _new_pipes()
    intermediate = -1
    intermediate_pidfd = -1
    pid1 = -1
    pid1_pidfd = -1
    reap_release_sent = False
    record: dict[str, Any] = {
        "attempt_status": "not-reached", "stage": "wrapper-protocol",
        "syscall": "unknown", "errno": None, "errno_name": None,
        "started_unix_ns": None, "ended_unix_ns": None,
    }
    evidence: dict[str, Any] = {
        "namespace_links": {name: None for name in NAMESPACE_NAMES},
        "uid_map": None, "gid_map": None,
        "security": {"capabilities": {field: None for field in CAPABILITY_FIELDS},
                      "no_new_privs": None, "seccomp": None, "seccomp_filters": None,
                      "security_label_class": "unavailable"},
        "mountinfo": {"complete": False, "count": None, "sha256": None,
                       "proc_tree_summary": {"state": "unavailable", "reason": "not-reached"},
                       "omissions": ["PID1 namespace evidence unavailable"]},
    }
    old_sigchld = signal.getsignal(signal.SIGCHLD)
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    try:
        intermediate = os.fork()
        if intermediate == 0:
            _intermediate_main(workspace, maps, pipe_fds)
            os._exit(1)
        intermediate_pidfd = os.pidfd_open(intermediate, 0)
        parent_keep = {pipe_fds[name] for name in (
            "map_ready_r", "map_release_w", "pid_notice_r", "outcome_r", "ack_w",
            "namespace_evidence_r", "reap_release_w")}
        _close_pipe_fds(pipe_fds, parent_keep)

        deadline = time.monotonic() + MAP_HANDSHAKE_SECONDS
        map_message = _read_line(pipe_fds["map_ready_r"], deadline)
        if map_message != b"U":
            notice = _parse_wrapper_json(_read_line(pipe_fds["pid_notice_r"], deadline))
            if notice.get("kind") == "failure" and isinstance(notice.get("record"), dict):
                record = notice["record"]
            return record, evidence

        try:
            _write_parent_maps(workspace, intermediate, maps)
        except BaseException as error:  # noqa: BLE001 - preserve wrapper failure evidence
            record = _failure_record(error, default_stage="parent-map-handshake",
                                     default_operation="write-uid-gid-maps")
            record["attempt_status"] = "not-reached"
            _write_line(pipe_fds["map_release_w"], b"X")
            return record, evidence
        _write_line(pipe_fds["map_release_w"], b"M")

        notice = _parse_wrapper_json(_read_line(
            pipe_fds["pid_notice_r"], time.monotonic() + MAP_HANDSHAKE_SECONDS))
        if notice.get("kind") == "failure" and isinstance(notice.get("record"), dict):
            record = notice["record"]
            return record, evidence
        if notice.get("kind") != "pid1" or type(notice.get("pid")) is not int:
            raise Refused("direct PID1 identity notice is malformed")
        pid1 = notice["pid"]
        if pid1 <= 1 or pid1 > 2**31 - 1:
            raise Refused("direct PID1 identity is outside its valid range")
        pid1_pidfd = os.pidfd_open(pid1, 0)
        if not _pidfd_is_alive(pid1_pidfd):
            raise Refused("direct PID1 exited before its outcome was collected")
        raw_outcome = _read_line(pipe_fds["outcome_r"], time.monotonic() + PID1_SECONDS)
        record = _parse_wrapper_json(raw_outcome)
        allowed_record_fields = {
            "attempt_status", "stage", "syscall", "errno", "errno_name",
            "started_unix_ns", "ended_unix_ns",
        }
        if set(record) != allowed_record_fields:
            raise Refused("direct PID1 outcome has an unexpected shape")
        record["stage"] = _safe_stage(record["stage"])
        record["syscall"] = _safe_operation(record["syscall"])
        if type(record["errno"]) is not int or record["errno"] <= 0:
            record["errno"] = None
        evidence, mountinfo = _read_namespace_evidence_packet(
            pipe_fds["namespace_evidence_r"], time.monotonic() + PID1_SECONDS)
        _retain_received_mountinfo(evidence, mountinfo, evidence_dir)
        if not _pidfd_is_alive(pid1_pidfd):
            raise Refused("direct PID1 exited during namespace evidence collection")
        _write_line(pipe_fds["ack_w"], b"X")
        _write_line(pipe_fds["reap_release_w"], b"E")
        reap_release_sent = True
        _wait_direct_child(
            intermediate, time.monotonic() + DIAGNOSTIC_WRAPPER_DEADLINE_SECONDS
            + DIAGNOSTIC_STOP_SECONDS + 2.0)
        intermediate = -1
        return record, evidence
    except BaseException as error:  # noqa: BLE001 - bound every wrapper exit path
        failure = _failure_record(error, default_stage="wrapper-timeout")
        failure["attempt_status"] = "not-reached"
        record = failure
        return record, evidence
    finally:
        if pid1_pidfd >= 0 and intermediate > 0:
            try:
                _send_pidfd_signal(pid1_pidfd, signal.SIGKILL)
            except Refused:
                pass
        if intermediate > 0 and not reap_release_sent:
            try:
                _write_line(pipe_fds["reap_release_w"], b"A")
            except OSError:
                pass
            reap_release_sent = True
        if intermediate > 0:
            try:
                _wait_direct_child(
                    intermediate, time.monotonic() + DIAGNOSTIC_WRAPPER_DEADLINE_SECONDS
                    + DIAGNOSTIC_STOP_SECONDS + 2.0)
                intermediate = -1
            except (TimeoutError, Refused):
                try:
                    if intermediate_pidfd >= 0:
                        _send_pidfd_signal(intermediate_pidfd, signal.SIGKILL)
                    else:
                        os.kill(intermediate, signal.SIGKILL)
                except (OSError, Refused):
                    pass
                try:
                    _wait_direct_child(intermediate, time.monotonic() + 2.0)
                    intermediate = -1
                except (TimeoutError, Refused):
                    pass
        for fd in (pid1_pidfd, intermediate_pidfd):
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
        _close_pipe_fds(pipe_fds, set())
        signal.signal(signal.SIGCHLD, old_sigchld)


def _capture_source_state(control, workspace) -> dict[str, Any]:
    root = pathlib.Path(__file__).resolve().parents[2]
    commit = _run_bounded_stdout(
        ["/usr/bin/git", "-C", str(root), "rev-parse", "--verify", "HEAD"],
        max_bytes=128, timeout=3)
    status = _run_bounded_stdout(
        ["/usr/bin/git", "-C", str(root), "status", "--porcelain", "--untracked-files=normal"],
        max_bytes=MAX_SOURCE_STATUS_BYTES, timeout=3)
    try:
        commit_text = commit.stdout.decode("ascii").strip() if commit is not None else ""
    except UnicodeError:
        commit_text = ""
    commit_sha = (commit_text if commit is not None and commit.returncode == 0
                  and re.fullmatch(r"[0-9a-f]{40,64}", commit_text) else None)
    dirty = (bool(status.stdout) if status is not None and status.returncode == 0 else None)
    script_bytes = pathlib.Path(__file__).read_bytes()
    control_bytes = _read_protected_file(CONTROL_HELPER, max_bytes=4 * 1024 * 1024)
    workspace_path = pathlib.Path(workspace.__file__)
    workspace_bytes = _read_protected_file(workspace_path, max_bytes=8 * 1024 * 1024)
    return {
        "source_commit_sha": commit_sha,
        "source_dirty": dirty,
        "diagnostic_sha256": hashlib.sha256(script_bytes).hexdigest(),
        "profile_control_sha256": hashlib.sha256(control_bytes).hexdigest(),
        "production_workspace_sha256": hashlib.sha256(workspace_bytes).hexdigest(),
    }


def _read_systemd_version() -> str | None:
    result = _run_bounded_stdout([SYSTEMCTL, "--version"], max_bytes=4096, timeout=3)
    if result is None:
        return None
    if result.returncode != 0 or not result.stdout:
        return None
    try:
        first_line = result.stdout.decode("ascii").splitlines()[0]
    except (UnicodeError, IndexError):
        return None
    match = re.match(r"systemd\s+([0-9]{1,5})(?:\s|$)", first_line)
    return f"systemd {match.group(1)}" if match else None


def _require_supported_systemd_version() -> None:
    if _read_systemd_version() != SUPPORTED_SYSTEMD_VERSION:
        raise Refused("diagnostic effective-property and dependency checks require systemd 255")


def _read_kernel_version() -> str | None:
    try:
        value = os.uname().release
    except (AttributeError, OSError, ValueError):
        return None
    return value if re.fullmatch(r"[A-Za-z0-9._+-]{1,128}", value) else None


def _run_bounded_stdout(args: list[str], *, max_bytes: int,
                        timeout: float) -> subprocess.CompletedProcess | None:
    """Capture one fixed command's stdout without buffering beyond its byte cap."""
    if max_bytes <= 0 or timeout <= 0:
        return None
    try:
        process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL)
    except OSError:
        return None
    output = bytearray()
    deadline = time.monotonic() + timeout
    try:
        if process.stdout is None:
            return None
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("bounded command timed out")
            readable, _, _ = select.select([process.stdout], [], [], remaining)
            if not readable:
                raise TimeoutError("bounded command timed out")
            block = os.read(process.stdout.fileno(), min(65536, max_bytes + 1 - len(output)))
            if not block:
                break
            output.extend(block)
            if len(output) > max_bytes:
                process.kill()
                process.wait(timeout=2)
                return None
        process.wait(timeout=max(0, deadline - time.monotonic()))
        return subprocess.CompletedProcess(args, process.returncode, bytes(output))
    except (OSError, subprocess.SubprocessError, TimeoutError):
        try:
            if process.poll() is None:
                process.kill()
        except OSError:
            pass
        try:
            process.wait(timeout=2)
        except (OSError, subprocess.SubprocessError):
            pass
        return None
    finally:
        if process.stdout is not None:
            process.stdout.close()


KERNEL_WARNING_INTERPRETATION = (
    "host-wide time-correlated observation only; not attributed to the diagnostic child")


def _kernel_warning_unavailable() -> dict[str, Any]:
    return {"classification": "unavailable", "matched_records": 0,
            "interpretation": KERNEL_WARNING_INTERPRETATION}


def _collect_kernel_warning(evidence_dir: pathlib.Path, attempt: dict[str, Any]
                            ) -> dict[str, Any]:
    started, ended = attempt.get("started_unix_ns"), attempt.get("ended_unix_ns")
    if (type(started) is not int or type(ended) is not int or ended < started
            or not pathlib.Path(JOURNALCTL).exists()):
        return _kernel_warning_unavailable()
    since = max(0, started // 1_000_000_000 - 1)
    until = ended // 1_000_000_000 + 2
    args = [JOURNALCTL, "-k", "--no-pager", "--output=json",
            f"--lines={MAX_JOURNAL_LINES}", f"--since=@{since}", f"--until=@{until}",
            "--output-fields=__REALTIME_TIMESTAMP,_TRANSPORT,MESSAGE"]
    result = _run_bounded_stdout(args, max_bytes=MAX_JOURNAL_BYTES, timeout=4)
    if result is None:
        return _kernel_warning_unavailable()
    if result.returncode != 0:
        return _kernel_warning_unavailable()
    try:
        _write_private_file(evidence_dir / "kernel-journal.raw", result.stdout)
    except Refused:
        return _kernel_warning_unavailable()
    scoped = []
    for line in result.stdout.splitlines():
        if len(line) > 64 * 1024:
            continue
        try:
            row = json.loads(line)
        except (UnicodeError, json.JSONDecodeError):
            continue
        if (type(row) is not dict or row.get("_TRANSPORT") != "kernel"
                or not isinstance(row.get("MESSAGE"), str)):
            continue
        timestamp = row.get("__REALTIME_TIMESTAMP")
        if not isinstance(timestamp, str) or not timestamp.isdigit():
            continue
        micros = int(timestamp)
        if (started // 1000 - 1_000_000 <= micros <= ended // 1000 + 1_000_000):
            message = row["MESSAGE"].lower()
            if "proc" in message and ("mount" in message or "revealing" in message):
                scoped.append(message)
    if any("too revealing" in message or "mount_too_revealing" in message for message in scoped):
        classification = "mount_too_revealing_host_time_correlated_warning_observed"
    elif scoped:
        classification = "other_host_time_correlated_proc_mount_warning_observed"
    else:
        classification = "no_matching_host_time_correlated_warning_observed"
    return {"classification": classification, "matched_records": len(scoped),
            "interpretation": KERNEL_WARNING_INTERPRETATION}


def _systemd_config_digest(properties: dict[str, str]) -> str:
    stable = {key: value for key, value in properties.items()
              if key not in VOLATILE_PROPERTIES}
    return _canonical_digest(stable)


def _safe_effective_properties(properties: dict[str, str]) -> dict[str, Any]:
    for value in properties.values():
        if len(value) > 4096 or "\n" in value or "\r" in value:
            raise Refused("effective systemd property exceeds its safe report bound")
    return {
        "ProtectKernelTunables": properties["ProtectKernelTunables"],
        "hardening": {key: properties[key] for key in HARDENING_PROPERTIES},
        "syscall_related": {key: properties[key] for key in SYSCALL_PROPERTIES},
    }


def _sanitize_proc_tree(value: object) -> dict[str, Any]:
    if type(value) is not dict or value.get("state") not in ("available", "unavailable"):
        raise Refused("proc-tree summary has an unexpected shape")
    if value["state"] == "unavailable":
        if set(value) != {"state", "reason"} or value.get("reason") not in {
                "oversized", "read-failed", "malformed", "budget-exceeded",
                "evidence-write-failed", "not-captured", "not-reached"}:
            raise Refused("unavailable proc-tree summary has an unsafe reason")
        return {"state": "unavailable", "reason": value["reason"]}
    expected = {"state", "selection_complete", "matched_entries", "omitted_entries", "entries"}
    if set(value) != expected or type(value["selection_complete"]) is not bool:
        raise Refused("available proc-tree summary has unexpected fields")
    matched, omitted, entries = (value["matched_entries"], value["omitted_entries"],
                                 value["entries"])
    if (type(matched) is not int or not 0 <= matched <= 16384
            or type(omitted) is not int or not 0 <= omitted <= matched
            or type(entries) is not list or len(entries) > 8
            or len(entries) + omitted != matched
            or value["selection_complete"] != (omitted == 0)):
        raise Refused("available proc-tree summary exceeds its count bounds")
    safe_entries = []
    locations = {"proc-root", "proc-sys", "proc-sysrq-trigger", "proc-irq",
                 "proc-bus", "proc-fs", "other-proc-descendant"}
    filesystems = {
        "9p", "autofs", "bpf", "btrfs", "cgroup", "cgroup2", "configfs",
        "debugfs", "devpts", "devtmpfs", "efivarfs", "ext2", "ext3", "ext4",
        "f2fs", "fuse", "fuseblk", "iso9660", "mqueue", "nfs", "nfs4",
        "overlay", "proc", "ramfs", "rootfs", "securityfs", "squashfs",
        "sysfs", "tmpfs", "tracefs", "udf", "vfat", "virtiofs", "xfs", "unknown",
    }
    entry_keys = {"mount_id", "parent_mount_id", "device", "location", "filesystem",
                  "root_is_slash", "read_only", "nosuid", "nodev", "noexec",
                  "super_read_only", "propagation"}
    for entry in entries:
        if type(entry) is not dict or set(entry) != entry_keys:
            raise Refused("proc-tree entry has unexpected fields")
        if (not isinstance(entry["mount_id"], str)
                or re.fullmatch(r"[0-9]{1,20}", entry["mount_id"]) is None
                or not isinstance(entry["parent_mount_id"], str)
                or re.fullmatch(r"[0-9]{1,20}", entry["parent_mount_id"]) is None
                or not isinstance(entry["device"], str)
                or re.fullmatch(r"[0-9]{1,20}:[0-9]{1,20}", entry["device"]) is None
                or entry["location"] not in locations or entry["filesystem"] not in filesystems
                or any(type(entry[field]) is not bool for field in (
                    "root_is_slash", "read_only", "nosuid", "nodev", "noexec",
                    "super_read_only"))
                or type(entry["propagation"]) is not list
                or any(item not in {"shared", "master", "propagate_from", "unbindable"}
                       for item in entry["propagation"])):
            raise Refused("proc-tree entry contains an unsafe value")
        safe_entries.append({key: entry[key] for key in sorted(entry_keys)})
    return {
        "state": "available", "selection_complete": value["selection_complete"],
        "matched_entries": matched, "omitted_entries": omitted, "entries": safe_entries,
    }


def _sanitize_mountinfo(value: object) -> dict[str, Any]:
    expected = {"complete", "count", "sha256", "proc_tree_summary", "omissions"}
    if type(value) is not dict or set(value) != expected or type(value["complete"]) is not bool:
        raise Refused("mountinfo evidence has an unexpected shape")
    count, digest, omissions = value["count"], value["sha256"], value["omissions"]
    if count is not None and (type(count) is not int or not 0 <= count <= 1_000_000):
        raise Refused("mountinfo record count is invalid")
    if digest is not None and (not isinstance(digest, str)
                               or re.fullmatch(r"[0-9a-f]{64}", digest) is None):
        raise Refused("mountinfo digest is invalid")
    if (value["complete"] and (count is None or digest is None)
            or not value["complete"] and (count is not None or digest is not None)):
        raise Refused("mountinfo completeness disagrees with its digest/count")
    if type(omissions) is not list or len(omissions) > 8:
        raise Refused("mountinfo omissions exceed their bound")
    safe_omissions = []
    for omission in omissions:
        if (not isinstance(omission, str) or len(omission) > 96
                or omission not in {
                    "mountinfo unavailable", "complete mountinfo exceeded fixed bound",
                     "complete mountinfo could not be read",
                     "mountinfo evidence could not be retained",
                     "proc-tree projection unavailable",
                     "PID1 namespace evidence unavailable",
                    "one or both identity maps unavailable"}
                and re.fullmatch(r"[0-9]{1,5} proc-tree entries omitted", omission) is None):
            raise Refused("mountinfo omission is not an allowlisted summary")
        safe_omissions.append(omission)
    return {"complete": value["complete"], "count": count, "sha256": digest,
            "proc_tree_summary": _sanitize_proc_tree(value["proc_tree_summary"]),
            "omissions": safe_omissions}


def _sanitize_security(value: object) -> dict[str, Any]:
    if type(value) is not dict or set(value) != {
            "capabilities", "no_new_privs", "seccomp", "seccomp_filters",
            "security_label_class"}:
        raise Refused("security evidence has an unexpected shape")
    capabilities = value["capabilities"]
    if type(capabilities) is not dict or set(capabilities) != set(CAPABILITY_FIELDS):
        raise Refused("capability evidence has an unexpected shape")
    safe_caps = {}
    for field in CAPABILITY_FIELDS:
        raw = capabilities[field]
        if raw is not None and (not isinstance(raw, str)
                                or re.fullmatch(r"[0-9a-f]{16}", raw) is None):
            raise Refused("capability evidence is malformed")
        safe_caps[field] = raw
    nnp, seccomp, filters = (value["no_new_privs"], value["seccomp"],
                             value["seccomp_filters"])
    if nnp is not None and (type(nnp) is not int or nnp not in (0, 1)):
        raise Refused("NoNewPrivs evidence is malformed")
    if seccomp is not None and (type(seccomp) is not int or seccomp not in (0, 1, 2)):
        raise Refused("seccomp evidence is malformed")
    if filters is not None and (type(filters) is not int or not 0 <= filters <= 1_000_000):
        raise Refused("seccomp filter evidence is malformed")
    label = value["security_label_class"]
    if label not in {"unavailable", "unconfined", "confined-enforce",
                     "confined-complain", "confined-unknown"}:
        raise Refused("security-label class is not allowlisted")
    return {"capabilities": safe_caps, "no_new_privs": nnp, "seccomp": seccomp,
            "seccomp_filters": filters, "security_label_class": label}


def _sanitize_maps(value: object) -> list[list[int]] | None:
    if value is None:
        return None
    if type(value) is not list or not value or len(value) > 68:
        raise Refused("identity map evidence has an unexpected shape")
    result = []
    for row in value:
        if (type(row) is not list or len(row) != 3
                or any(type(number) is not int or not 0 <= number < 2**32 for number in row)):
            raise Refused("identity map evidence contains an invalid row")
        result.append(list(row))
    return result


def _sanitize_source(value: object) -> dict[str, Any]:
    expected = {"source_commit_sha", "source_dirty", "diagnostic_sha256",
                "profile_control_sha256", "production_workspace_sha256",
                "owner_marker_sha256"}
    if type(value) is not dict or set(value) != expected:
        raise Refused("source provenance has an unexpected shape")
    commit = value["source_commit_sha"]
    if commit is not None and (not isinstance(commit, str)
                               or re.fullmatch(r"[0-9a-f]{40,64}", commit) is None):
        raise Refused("source commit identity is malformed")
    dirty = value["source_dirty"]
    if dirty is not None and type(dirty) is not bool:
        raise Refused("source dirty-state identity is malformed")
    result = {"source_commit_sha": commit, "source_dirty": dirty}
    for key in expected - {"source_commit_sha", "source_dirty"}:
        digest = value[key]
        if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            raise Refused("source digest is malformed")
        result[key] = digest
    return result


def _public_report(*, token: str, variant: str, profile: str, runtime_sha: str,
                   unit: DiagnosticUnit, attempt: dict[str, Any], evidence: dict[str, Any],
                   properties: dict[str, str] | None, source: dict[str, Any],
                   kernel_warning: dict[str, Any], classification: str) -> dict[str, Any]:
    if classification not in {
            "differential only", "setting insufficient", "non-reproduction", "inconclusive"}:
        raise Refused("comparison classification is invalid")
    errno_value = attempt.get("errno")
    if type(errno_value) is not int or errno_value <= 0:
        errno_value = None
    attempt_status = attempt.get("attempt_status", "unknown")
    if attempt_status not in {
            "mount-failed", "mounted-and-verified", "other-failure", "not-reached", "unknown"}:
        attempt_status = "unknown"
    if (not isinstance(runtime_sha, str)
            or re.fullmatch(r"[0-9a-f]{40,64}", runtime_sha) is None):
        raise Refused("profile runtime identity is malformed")
    namespace_links = evidence.get("namespace_links")
    if type(namespace_links) is not dict or set(namespace_links) != set(NAMESPACE_NAMES):
        namespace_links = {name: None for name in NAMESPACE_NAMES}
    safe_links = {}
    for name in NAMESPACE_NAMES:
        value = namespace_links[name]
        if value is not None and (not isinstance(value, str)
                                  or re.fullmatch(r"[a-z_]+:\[[0-9]{1,20}\]", value) is None):
            value = None
        safe_links[name] = value
    raw_mountinfo = evidence.get("mountinfo", {
        "complete": False, "count": None, "sha256": None,
        "proc_tree_summary": {"state": "unavailable", "reason": "read-failed"},
        "omissions": ["complete mountinfo could not be read"],
    })
    safe_security = _sanitize_security(evidence.get("security", {
        "capabilities": {field: None for field in CAPABILITY_FIELDS},
        "no_new_privs": None, "seccomp": None, "seccomp_filters": None,
        "security_label_class": "unavailable"}))
    safe_mountinfo = _sanitize_mountinfo(raw_mountinfo)
    safe_uid_map = _sanitize_maps(evidence.get("uid_map"))
    safe_gid_map = _sanitize_maps(evidence.get("gid_map"))
    safe_source = _sanitize_source(source)
    safe_warning = kernel_warning
    if (type(safe_warning) is not dict
            or set(safe_warning) != {"classification", "matched_records", "interpretation"}
            or safe_warning.get("classification") not in {
                "unavailable", "mount_too_revealing_host_time_correlated_warning_observed",
                "other_host_time_correlated_proc_mount_warning_observed",
                "no_matching_host_time_correlated_warning_observed"}
            or type(safe_warning.get("matched_records")) is not int
            or not 0 <= safe_warning["matched_records"] <= MAX_JOURNAL_LINES
            or safe_warning.get("interpretation") != KERNEL_WARNING_INTERPRETATION):
        raise Refused("kernel-warning classification is not allowlisted")
    report = {
        "schema": 1,
        "designation": LABEL,
        "qualification": NOT_QUALIFICATION,
        "comparison_classification": classification,
        "evidence_id": token,
        "variant": variant,
        "profile": profile,
        "profile_runtime_sha": runtime_sha,
        "attempt_status": attempt_status,
        "stage": _safe_stage(attempt.get("stage")),
        "syscall": _safe_operation(attempt.get("syscall")),
        "errno": errno_value,
        "errno_name": errno.errorcode.get(errno_value) if errno_value else None,
        "namespace_links": safe_links,
        "uid_map": safe_uid_map,
        "gid_map": safe_gid_map,
        "security": safe_security,
        "mountinfo": safe_mountinfo,
        "unit_sha256": hashlib.sha256(unit.unit_bytes).hexdigest(),
        "dropin_sha256": hashlib.sha256(unit.dropin_bytes).hexdigest(),
        "effective_systemd_properties_sha256": (
            _systemd_config_digest(properties) if properties else None),
        "effective_systemd": _safe_effective_properties(properties) if properties else None,
        "source": safe_source,
        "kernel_version": _read_kernel_version(),
        "systemd_version": _read_systemd_version(),
        "kernel_warning": safe_warning,
        "omissions": [],
    }
    if any(value is None for value in report["namespace_links"].values()):
        report["omissions"].append("one or more namespace links unavailable")
    if report["uid_map"] is None or report["gid_map"] is None:
        report["omissions"].append("one or both identity maps unavailable")
    if not report["mountinfo"].get("complete", False):
        report["omissions"].append("complete mountinfo unavailable")
    if report["effective_systemd"] is None:
        report["omissions"].append("effective systemd properties unavailable")
    encoded = json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    if len(encoded) > 32 * 1024:
        raise Refused("allowlisted report exceeds its fixed bound")
    return report


def _write_json_private(path: pathlib.Path, value: dict[str, Any]) -> None:
    data = json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True).encode("ascii")
    if len(data) > MAX_ATTEMPT_BYTES:
        raise Refused("private diagnostic JSON exceeds its fixed size bound")
    _write_private_file(path, data)


def _unit_worker_identity(run_token: str, evidence_dir: pathlib.Path) -> tuple[str, str]:
    if os.geteuid() != 0 or os.getuid() != 0:
        raise Refused("diagnostic worker must run as host root")
    if re.fullmatch(r"[0-9a-f]{24}", run_token) is None:
        raise Refused("diagnostic worker run identity is malformed")
    invocation = os.environ.get("INVOCATION_ID", "")
    exec_pid = os.environ.get("SYSTEMD_EXEC_PID", "")
    if re.fullmatch(r"[0-9a-f]{32}", invocation) is None or exec_pid != str(os.getpid()):
        raise Refused("diagnostic worker is not the exact systemd ExecStart process")
    cgroup = pathlib.Path("/proc/self/cgroup").read_bytes()
    match = re.fullmatch(
        rb"0::/system\.slice/" + re.escape(DIAGNOSTIC_UNIT_PREFIX.encode())
        + run_token.encode() + rb"-(a|b)\.service\n?", cgroup)
    if match is None:
        raise Refused("diagnostic worker is outside its unique systemd unit")
    suffix = match.group(1).decode("ascii")
    variant = "A" if suffix == "a" else "B"
    unit_name = f"{DIAGNOSTIC_UNIT_PREFIX}{run_token}-{suffix}.service"
    runtime_name = f"{DIAGNOSTIC_RUNTIME_PREFIX}{run_token}-{suffix}"
    if os.environ.get("RUNTIME_DIRECTORY") != f"/run/{runtime_name}":
        raise Refused("diagnostic worker RuntimeDirectory identity differs")
    _safe_directory(evidence_dir, mode=0o700)
    _safe_directory(evidence_dir / suffix, mode=0o700)
    try:
        members = _production_workspace_for_worker()._cgroup_members(
            f"/system.slice/{unit_name}")
    except BaseException as error:
        raise Refused("diagnostic worker cgroup could not be verified") from error
    if members != {os.getpid()}:
        raise Refused("diagnostic worker cgroup has unexpected descendants")
    return variant, unit_name


_WORKER_CONTEXT = None
_WORKER_LOCK_FDS: list[int] = []
_TERMINATION_REQUESTED = False


def _record_sigterm(_signum, _frame) -> None:
    global _TERMINATION_REQUESTED
    _TERMINATION_REQUESTED = True


def _check_sigterm_requested() -> None:
    if _TERMINATION_REQUESTED:
        raise Refused("diagnostic orchestration received SIGTERM")


def _install_sigterm_guard():
    global _TERMINATION_REQUESTED
    _TERMINATION_REQUESTED = False
    previous = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGTERM, _record_sigterm)
    return previous


def _finish_orchestration(*, installed: list[dict[str, Any]], manager_reloaded: bool,
                          control, workspace, lock_fds: tuple[int, ...], previous_sigterm,
                           sigterm_handler_installed: bool) -> BaseException | None:
    cleanup_error = None
    if installed:
        # An unknown or active unit is a lifecycle interlock, not an ordinary
        # cleanup error. Retain every parent lease while stopping/verifying.
        _hold_lifecycle_until_diagnostic_units_stopped(
            installed, workspace, manager_reloaded=manager_reloaded)
        try:
            _cleanup_unit_links(installed, manager_reloaded=manager_reloaded,
                                control=control, workspace=workspace,
                                units_stopped_verified=True)
        except BaseException as error:  # noqa: BLE001 - exact cleanup fails closed
            cleanup_error = error
    for fd in lock_fds:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                cleanup_error = cleanup_error or Refused("diagnostic lock release failed")
    if sigterm_handler_installed:
        # _record_sigterm never raises, so repeated TERM cannot interrupt cleanup.
        signal.signal(signal.SIGTERM, previous_sigterm)
    if cleanup_error is None:
        _check_sigterm_requested()
    return cleanup_error


def _production_workspace_for_worker():
    global _WORKER_CONTEXT
    if _WORKER_CONTEXT is None:
        control = _load_control()
        if (pathlib.Path(control.CODE_LOCK) != CODE_LOCK_PARENT / CODE_LOCK_NAME
                or pathlib.Path(control.CODE_MARKER) != CODE_LOCK_PARENT / CODE_MARKER_NAME):
            raise Refused("installed helper code-lock contract differs from the diagnostic")
        maintenance_fd = control._take_maintenance_lock(exclusive=False)
        sha_fd = -1
        try:
            _core, mapping, instance = control._load_profile(
                _WORKER_PROFILE, owner_uid=None, verify_runtime=True, require_ready=True)
            if mapping.get("workspace") is None:
                raise Refused("selected profile workspace is not assigned")
            sha_fd = control._take_sha_lock(
                mapping["runtime"]["sha"], exclusive=False, create=False)
            if (control._runtime_manifest(mapping["runtime"]["sha"])
                    != mapping["runtime"]["manifest_sha256"]):
                raise Refused("pinned profile runtime changed before worker use")
            workspace = control._workspace_policy(instance)
        except BaseException:
            if sha_fd >= 0:
                os.close(sha_fd)
            os.close(maintenance_fd)
            raise
        _WORKER_LOCK_FDS.extend((maintenance_fd, sha_fd))
        _WORKER_CONTEXT = (control, mapping, instance, workspace)
    return _WORKER_CONTEXT[3]


_WORKER_PROFILE = ""


def _unit_worker(args) -> int:
    global _WORKER_CONTEXT, _WORKER_PROFILE
    _WORKER_PROFILE = args.profile
    _require_supported_systemd_version()
    code_fd = _take_preimport_code_lease()
    try:
        evidence_dir = pathlib.Path(args.evidence_dir)
        variant, unit_name = _unit_worker_identity(args.run_token, evidence_dir)
        _load_manager_mount_snapshot(
            evidence_dir, expected_sha256=args.manager_mountinfo_sha256,
            expected_namespace=args.manager_mount_namespace)
        workspace = _production_workspace_for_worker()
        control, mapping, instance, _workspace = _WORKER_CONTEXT
        if (mapping.get("workspace") is None or instance.workspace_uid is None
                or mapping.get("state") != "ready"):
            raise Refused("selected diagnostic profile is not assigned and ready")
        _assert_profile_stopped(control, instance)
        run_dir = evidence_dir
        production_unit = _read_private_file(
            run_dir / "production-workspace.unit", max_bytes=MAX_UNIT_BYTES)
        production_dropin = _read_private_file(
            run_dir / "production-workspace.dropin", max_bytes=16 * 1024)
        actual_unit, actual_dropin = _capture_actual_production_unit(control, instance)
        if actual_unit != production_unit or actual_dropin != production_dropin:
            raise Refused("worker production source differs from its private run snapshot")
        production_properties = _get_systemd_properties(instance.workspace_unit)
        validate_production_effective_properties(
            production_properties, production_unit=production_unit,
            dropin=production_dropin, instance=instance)
        expected_units = build_diagnostic_units(
            production_unit, production_dropin, token=args.run_token,
            profile=args.profile, vm_name=args.vm_name, runner_path=pathlib.Path(__file__),
            run_dir=run_dir, instance=instance, control=control,
            manager_mountinfo_sha256=args.manager_mountinfo_sha256,
            manager_mount_namespace=args.manager_mount_namespace)
        unit = next(item for item in expected_units if item.variant == variant)
        source_path = run_dir / "units" / f"{variant.lower()}-source.unit"
        if _read_private_file(source_path, max_bytes=MAX_UNIT_BYTES) != unit.unit_bytes:
            raise Refused("worker private diagnostic source differs from its generated identity")
        properties = _get_systemd_properties(unit_name)
        validate_effective_properties(
            production_properties, properties, unit=unit, run_dir=run_dir,
            expected_state="activating")
        _assert_dependency_prerequisites(properties)

        owner = pwd.getpwuid(mapping["owner_uid"])
        maps = workspace.workspace_identity_maps(
            service_uid=instance.workspace_uid, service_gid=instance.workspace_gid,
            owner_uid=mapping["owner_uid"], owner_gid=owner.pw_gid,
            supplementary_gids=os.getgrouplist(owner.pw_name, owner.pw_gid))
        worker_evidence_dir = evidence_dir / variant.lower()
        attempt, evidence = _run_production_wrapper(
            workspace, maps, worker_evidence_dir)
        report = {"attempt": attempt, "evidence": evidence}
        _write_json_private(worker_evidence_dir / "attempt.json", report)
        return 0
    finally:
        for fd in reversed(_WORKER_LOCK_FDS):
            os.close(fd)
        _WORKER_LOCK_FDS.clear()
        _WORKER_CONTEXT = None
        os.close(code_fd)


def _unit_runtime_identity(unit: DiagnosticUnit) -> tuple[int, int] | None:
    try:
        info = os.lstat(unit.runtime_path)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise Refused("diagnostic scratch path cannot be inspected") from error
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != 0 or info.st_gid != 0
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise Refused("diagnostic scratch directory has unsafe identity or mode")
    return info.st_dev, info.st_ino


def _stop_and_verify_unit(control, workspace, unit: DiagnosticUnit,
                          runtime_identity: tuple[int, int] | None) -> None:
    deadline = time.monotonic() + DIAGNOSTIC_STOP_SECONDS + 5
    while time.monotonic() < deadline:
        try:
            if _diagnostic_systemd_state(unit.unit_name) != "inactive":
                _systemctl(["stop", unit.unit_name],
                           timeout=DIAGNOSTIC_STOP_SECONDS + 5)
            _assert_diagnostic_unit_stopped_and_empty(workspace, unit.unit_name)
            break
        except BaseException:  # noqa: BLE001 - unknown state must enter recovery
            # An unknown state is not proof of inactivity. The orchestration
            # recovery hold will retry without a deadline if this bounded phase fails.
            try:
                _systemctl(["stop", unit.unit_name],
                           timeout=DIAGNOSTIC_STOP_SECONDS + 5)
            except BaseException:  # noqa: BLE001, S110 - keep retrying exact stop
                pass
            try:
                time.sleep(0.05)
            except BaseException:  # noqa: BLE001, S110 - interrupts cannot skip cleanup
                pass
    else:
        raise Refused("diagnostic service did not stop within its fixed bound")
    try:
        info = os.lstat(unit.runtime_path)
    except FileNotFoundError:
        return
    if (runtime_identity is None or not stat.S_ISDIR(info.st_mode)
            or stat.S_ISLNK(info.st_mode) or (info.st_dev, info.st_ino) != runtime_identity
            or info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode) != 0o700
            or os.listdir(unit.runtime_path)):
        raise Refused("diagnostic scratch cleanup identity changed")
    os.rmdir(unit.runtime_path)


def _assert_diagnostic_unit_stopped_and_empty(workspace, unit_name: str) -> None:
    if (_diagnostic_systemd_state(unit_name) != "inactive"
            or _diagnostic_has_pending_job(unit_name)):
        raise Refused("diagnostic unit is active, transitioning, or has a pending job")
    properties = _get_systemd_properties(unit_name)
    if properties["ControlGroup"]:
        if workspace is None:
            raise Refused("diagnostic unit cgroup verifier is unavailable")
        members = workspace._cgroup_members(properties["ControlGroup"], missing_ok=True)
        if members:
            raise Refused("diagnostic unit cgroup retains a process after stop")


def _hold_lifecycle_until_diagnostic_units_stopped(installed: list[dict[str, Any]],
                                                    workspace, *,
                                                    manager_reloaded: bool) -> None:
    """Keep parent lifecycle leases until all unique units are proved inactive."""
    while True:
        all_stopped = True
        for record in installed:
            # Before daemon-reload, and before any start request, this unique
            # fragment cannot be active in the manager. A failed/rejected reload
            # is therefore recoverable without waiting on a nonexistent unit.
            if not manager_reloaded and not record.get("start_attempted", False):
                continue
            unit_name = record["unit_name"]
            try:
                state = _diagnostic_systemd_state(unit_name)
            except BaseException:  # noqa: BLE001 - unknown state retains the lifecycle hold
                state = None
            if state != "inactive":
                try:
                    _systemctl(["stop", unit_name],
                               timeout=DIAGNOSTIC_STOP_SECONDS + 5)
                except BaseException:  # noqa: BLE001, S110 - retry stop while unproved
                    pass
            try:
                _assert_diagnostic_unit_stopped_and_empty(workspace, unit_name)
            except BaseException:  # noqa: BLE001 - unverified unit state keeps all locks held
                all_stopped = False
                try:
                    _systemctl(["stop", unit_name],
                               timeout=DIAGNOSTIC_STOP_SECONDS + 5)
                except BaseException:  # noqa: BLE001, S110 - retry stop while unproved
                    pass
        if all_stopped:
            return
        try:
            time.sleep(0.1)
        except BaseException:  # noqa: BLE001, S110 - repeated interrupts cannot release locks
            # Repeated TERM/interrupts cannot release locks while state is unknown.
            pass


def _runtime_object_created(path: pathlib.Path, kind: str) -> None:
    """Fault-injection seam: the cleanup ledger is already durable in memory."""


def _record_runtime_object(record: dict[str, Any], path: pathlib.Path,
                           kind: str) -> dict[str, Any]:
    item = {"path": path, "kind": kind, "status": "pending", "complete": False}
    record["objects"].append(item)
    return item


def _create_runtime_file(record: dict[str, Any], path: pathlib.Path, payload: bytes) -> None:
    item = _record_runtime_object(record, path, "file")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
                     0o600)
    except OSError as error:
        try:
            os.lstat(path)
        except FileNotFoundError:
            item["status"] = "absent"
        except OSError:
            item["status"] = "uncertain"
        else:
            item["status"] = "conflict"
        raise Refused("diagnostic systemd unit file could not be created exclusively") from error
    try:
        info = os.fstat(fd)
        item.update(status="created", device=info.st_dev, inode=info.st_ino,
                    owner=info.st_uid, group=info.st_gid)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            item["status"] = "uncertain"
            raise Refused("created diagnostic unit file has an unexpected identity")
        _runtime_object_created(path, "file")
        os.fchown(fd, os.geteuid(), os.getegid())
        owned = os.fstat(fd)
        item.update(owner=owned.st_uid, group=owned.st_gid)
        os.fchmod(fd, 0o600)
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise Refused("diagnostic systemd unit write made no progress")
            view = view[written:]
        os.fsync(fd)
        final = os.fstat(fd)
        if ((final.st_dev, final.st_ino) != (item["device"], item["inode"])
                or not stat.S_ISREG(final.st_mode) or final.st_nlink != 1
                or final.st_uid != os.geteuid() or final.st_gid != os.getegid()
                or stat.S_IMODE(final.st_mode) != 0o600):
            item["status"] = "uncertain"
            raise Refused("created diagnostic unit file identity changed during installation")
        item.update(owner=final.st_uid, group=final.st_gid, complete=True,
                    sha256=hashlib.sha256(payload).hexdigest())
    finally:
        os.close(fd)


def _create_runtime_directory(record: dict[str, Any], path: pathlib.Path) -> None:
    item = _record_runtime_object(record, path, "directory")
    try:
        os.mkdir(path, 0o700)
    except OSError as error:
        try:
            os.lstat(path)
        except FileNotFoundError:
            item["status"] = "absent"
        except OSError:
            item["status"] = "uncertain"
        else:
            item["status"] = "conflict"
        raise Refused("diagnostic systemd drop-in directory could not be created exclusively") from error
    info = os.lstat(path)
    item.update(status="created", device=info.st_dev, inode=info.st_ino,
                owner=info.st_uid, group=info.st_gid, mode=stat.S_IMODE(info.st_mode))
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        item["status"] = "uncertain"
        raise Refused("created diagnostic drop-in directory has an unexpected identity")
    _runtime_object_created(path, "directory")
    os.chown(path, os.geteuid(), os.getegid())
    owned = os.lstat(path)
    item.update(owner=owned.st_uid, group=owned.st_gid,
                mode=stat.S_IMODE(owned.st_mode))
    os.chmod(path, 0o700)
    final = os.lstat(path)
    if ((final.st_dev, final.st_ino) != (item["device"], item["inode"])
            or not stat.S_ISDIR(final.st_mode) or stat.S_ISLNK(final.st_mode)
            or final.st_uid != os.geteuid() or final.st_gid != os.getegid()
            or stat.S_IMODE(final.st_mode) != 0o700):
        item["status"] = "uncertain"
        raise Refused("created diagnostic drop-in directory identity changed")
    item.update(owner=final.st_uid, group=final.st_gid,
                mode=stat.S_IMODE(final.st_mode), complete=True)


def _verify_runtime_object(item: dict[str, Any]) -> None:
    if item["status"] == "absent":
        return
    if item["status"] != "created":
        raise Refused("diagnostic runtime object identity is uncertain; retaining configuration")
    path = item["path"]
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        raise Refused("diagnostic runtime object disappeared before exact cleanup")
    if ((info.st_dev, info.st_ino) != (item["device"], item["inode"])
            or info.st_uid != item["owner"] or info.st_gid != item["group"]):
        raise Refused("diagnostic runtime object identity changed; retaining configuration")
    if item["kind"] == "file":
        if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_nlink != 1:
            raise Refused("diagnostic runtime file identity changed; retaining configuration")
        if item["complete"]:
            flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
            fd = os.open(path, flags)
            try:
                opened = os.fstat(fd)
                if ((opened.st_dev, opened.st_ino) != (item["device"], item["inode"])
                        or opened.st_uid != item["owner"] or opened.st_gid != item["group"]
                        or stat.S_IMODE(opened.st_mode) != 0o600
                        or opened.st_size < 0 or opened.st_size > MAX_UNIT_BYTES):
                    raise Refused("diagnostic runtime file metadata changed; retaining configuration")
                payload = bytearray()
                while block := os.read(fd, min(65536, MAX_UNIT_BYTES + 1 - len(payload))):
                    payload.extend(block)
                    if len(payload) > MAX_UNIT_BYTES:
                        raise Refused("diagnostic runtime file exceeds its cleanup bound")
                actual = bytes(payload)
            finally:
                os.close(fd)
            if hashlib.sha256(actual).hexdigest() != item["sha256"]:
                raise Refused("diagnostic runtime file digest changed; retaining configuration")
    elif (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
          or stat.S_IMODE(info.st_mode) != item["mode"]):
        raise Refused("diagnostic runtime directory identity changed; retaining configuration")


def _install_private_unit(unit: DiagnosticUnit, run_dir: pathlib.Path,
                          installed: list[dict[str, Any]]) -> dict[str, Any]:
    record: dict[str, Any] = {
        "unit": unit, "unit_name": unit.unit_name, "run_dir": run_dir,
        "objects": [], "start_attempted": False,
    }
    # Register the unit before the first mutation. Every object entry is then
    # appended before its create syscall, and filled from the returned inode
    # before any later chmod/write/reload syscall can fail.
    installed.append(record)
    _create_runtime_file(record, unit.unit_path, unit.unit_bytes)
    _create_runtime_directory(record, unit.dropin_dir)
    _create_runtime_file(
        record, unit.dropin_dir / "90-diagnostic-workspace.conf", unit.dropin_bytes)
    return record


def _cleanup_unit_links(installed: list[dict[str, Any]], *, manager_reloaded: bool,
                        control=None, workspace=None,
                        units_stopped_verified: bool = False) -> None:
    if manager_reloaded:
        for record in installed:
            unit_name = record["unit_name"]
            properties = _get_systemd_properties(unit_name)
            _validate_diagnostic_loaded_identity(properties, record["unit"])
            if not units_stopped_verified:
                _assert_diagnostic_unit_stopped_and_empty(workspace, unit_name)

    # Preflight every item before removing any of them. An uncertain identity
    # retains all runtime files and the private evidence needed for recovery.
    for record in installed:
        for item in record["objects"]:
            _verify_runtime_object(item)

    for record in reversed(installed):
        for item in reversed(record["objects"]):
            if item["status"] == "absent":
                continue
            _verify_runtime_object(item)
            if item["kind"] == "directory":
                os.rmdir(item["path"])
            else:
                os.unlink(item["path"])
    if installed:
        result = _systemctl(["daemon-reload"], timeout=15)
        if result.returncode != 0:
            raise Refused("systemd did not release the removed diagnostic unit identities")


def _start_diagnostic_unit(unit: DiagnosticUnit) -> subprocess.CompletedProcess:
    expected_name = re.fullmatch(
        re.escape(DIAGNOSTIC_UNIT_PREFIX) + r"[0-9a-f]{24}-[ab]\.service",
        unit.unit_name)
    directives = _unit_directives(unit.unit_bytes)
    if (expected_name is None or unit.variant not in ("A", "B")
            or unit.unit_name.rsplit("-", 1)[-1] != f"{unit.variant.lower()}.service"
            or unit.unit_path != SYSTEMD_UNIT_ROOT / unit.unit_name
            or directives.get("Type") != ["oneshot"]
            or len(directives.get("ExecStart", [])) != 1
            or directives.get("ExecStartPost") != [""]):
        raise Refused("refusing to start a unit outside the unique diagnostic identity")
    return _systemctl(
        ["--job-mode=ignore-dependencies", "start", unit.unit_name],
        timeout=SYSTEMD_START_SECONDS)


def _run_variant(control, workspace, instance, unit: DiagnosticUnit,
                 production_properties: dict[str, str], run_dir: pathlib.Path,
                 vm_name: str) -> dict[str, Any]:
    _assert_profile_stopped(control, instance)
    if os.path.lexists(unit.runtime_path):
        raise Refused("unique diagnostic RuntimeDirectory already exists")
    production_unit = _read_private_file(
        run_dir / "production-workspace.unit", max_bytes=MAX_UNIT_BYTES)
    production_dropin = _read_private_file(
        run_dir / "production-workspace.dropin", max_bytes=16 * 1024)
    actual_unit, actual_dropin = _capture_actual_production_unit(control, instance)
    if actual_unit != production_unit or actual_dropin != production_dropin:
        raise Refused("production source changed before the diagnostic unit start")
    current_production = _get_systemd_properties(instance.workspace_unit)
    validate_production_effective_properties(
        current_production, production_unit=production_unit, dropin=production_dropin,
        instance=instance)
    prestart_properties = _get_systemd_properties(unit.unit_name)
    validate_effective_properties(
        current_production, prestart_properties, unit=unit, run_dir=run_dir,
        expected_state="inactive")
    _assert_dependency_prerequisites(prestart_properties)
    runtime_identity = None
    properties = None
    attempt = None
    evidence = None
    warning = _kernel_warning_unavailable()
    start_result = None
    properties_validated = False
    try:
        start_result = _start_diagnostic_unit(unit)
        _check_sigterm_requested()
        runtime_identity = _unit_runtime_identity(unit)
        if start_result.returncode == 0:
            if runtime_identity is None:
                raise Refused("systemd did not create the unique diagnostic scratch directory")
            properties = _get_systemd_properties(unit.unit_name)
            validate_effective_properties(production_properties, properties,
                                          unit=unit, run_dir=run_dir)
            properties_validated = True
            evidence_path = run_dir / unit.variant.lower() / "attempt.json"
            raw = _read_private_file(evidence_path, max_bytes=MAX_ATTEMPT_BYTES)
            parsed = _parse_wrapper_json(raw, max_bytes=MAX_ATTEMPT_BYTES)
            if set(parsed) != {"attempt", "evidence"}:
                raise Refused("diagnostic attempt evidence has an unexpected shape")
            attempt, evidence = parsed["attempt"], parsed["evidence"]
            if type(attempt) is not dict or type(evidence) is not dict:
                raise Refused("diagnostic attempt evidence is malformed")
            warning = _collect_kernel_warning(run_dir / unit.variant.lower(), attempt)
        else:
            try:
                raw = _read_private_file(
                    run_dir / unit.variant.lower() / "attempt.json", max_bytes=MAX_ATTEMPT_BYTES)
                parsed = _parse_wrapper_json(raw, max_bytes=MAX_ATTEMPT_BYTES)
                if set(parsed) == {"attempt", "evidence"}:
                    attempt, evidence = parsed["attempt"], parsed["evidence"]
            except Refused:
                pass
        return {
            "attempt": attempt, "evidence": evidence, "properties": properties,
            "kernel_warning": warning,
            "start_succeeded": start_result.returncode == 0,
            "effective_properties_validated": properties_validated,
            "ab_comparison_succeeded": False,
        }
    finally:
        if runtime_identity is None:
            try:
                runtime_identity = _unit_runtime_identity(unit)
            except Refused:
                runtime_identity = None
        _stop_and_verify_unit(control, workspace, unit, runtime_identity)
        _assert_profile_stopped(control, instance)
        _check_sigterm_requested()


def _result_classification(a: dict[str, Any] | None, b: dict[str, Any] | None) -> str:
    if (not a or not b or a.get("start_succeeded") is not True
            or b.get("start_succeeded") is not True
            or a.get("effective_properties_validated") is not True
            or b.get("effective_properties_validated") is not True
            or a.get("ab_comparison_succeeded") is not True
            or b.get("ab_comparison_succeeded") is not True
            or not isinstance(a.get("properties"), dict)
            or not isinstance(b.get("properties"), dict)
            or set(a["properties"]) != set(SYSTEMD_PROPERTIES)
            or set(b["properties"]) != set(SYSTEMD_PROPERTIES)
            or not isinstance(a.get("attempt"), dict)
            or not isinstance(b.get("attempt"), dict)):
        return "inconclusive"
    a_status = a["attempt"].get("attempt_status")
    b_status = b["attempt"].get("attempt_status")
    if a_status == "mount-failed" and b_status == "mounted-and-verified":
        return "differential only"
    if a_status == "mount-failed" and b_status == "mount-failed":
        return "setting insufficient"
    if a_status == "mounted-and-verified" and b_status == "mounted-and-verified":
        return "non-reproduction"
    return "inconclusive"


def _capture_actual_production_unit(control, instance) -> tuple[bytes, bytes]:
    generated = control._expected_unit_text(instance, role="workspace")
    control._verify_unit_bytes(instance.workspace_unit, generated)
    control._verify_workspace_dropin(instance, control._expected_workspace_dropin(instance))
    actual_unit_path = pathlib.Path("/etc/systemd/system") / instance.workspace_unit
    actual_unit = _read_protected_file(actual_unit_path, max_bytes=MAX_UNIT_BYTES,
                                       expected_mode=0o644)
    actual_dropin = _read_protected_file(
        instance.workspace_dropin, max_bytes=16 * 1024, expected_mode=0o644)
    if actual_unit != generated or actual_dropin != control._expected_workspace_dropin(instance):
        raise Refused("selected profile unit differs from actual profile-control generation")
    return actual_unit, actual_dropin


def _run_authorized(args) -> tuple[int, dict[str, Any] | None]:
    if not args.run or not args.profile or not args.acknowledge_disposable_vm:
        raise Refused("both explicit run and disposable-VM acknowledgement are required")
    if os.geteuid() != 0 or os.getuid() != 0:
        raise Refused("diagnostic orchestration must run as host root")
    _require_supported_systemd_version()
    try:
        systemd_info = os.lstat(SYSTEMD_UNIT_ROOT)
    except OSError as error:
        raise Refused("systemd runtime unit directory is unavailable") from error
    if (not stat.S_ISDIR(systemd_info.st_mode) or stat.S_ISLNK(systemd_info.st_mode)
            or systemd_info.st_uid != 0 or systemd_info.st_gid != 0
            or systemd_info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
        raise Refused("systemd runtime unit directory is unavailable")
    code_fd = -1
    control = None
    maintenance_fd = -1
    operation_fd = -1
    sha_fd = -1
    installed: list[dict[str, Any]] = []
    manager_reloaded = False
    run_dir = None
    final_public: dict[str, Any] | None = None
    previous_sigterm = None
    sigterm_handler_installed = False
    try:
        previous_sigterm = _install_sigterm_guard()
        sigterm_handler_installed = True
        code_fd = _take_preimport_code_lease()
        _check_sigterm_requested()
        control = _load_control()
        if (pathlib.Path(control.CODE_LOCK) != CODE_LOCK_PARENT / CODE_LOCK_NAME
                or pathlib.Path(control.CODE_MARKER) != CODE_LOCK_PARENT / CODE_MARKER_NAME):
            raise Refused("installed helper code-lock contract differs from the diagnostic")
        maintenance_fd = control._take_maintenance_lock(exclusive=False)
        _check_sigterm_requested()
        if re.fullmatch(control._core()._instance_policy().PROFILE_NAME, args.profile) is None:
            raise Refused("profile selector is malformed")
        operation_fd = control._take_profile_operation_lock(args.profile)
        _check_sigterm_requested()
        core, mapping, instance = control._load_profile(
            args.profile, verify_runtime=True, require_ready=True)
        _check_sigterm_requested()
        sha_fd = control._take_sha_lock(
            mapping["runtime"]["sha"], exclusive=False, create=False)
        if (control._runtime_manifest(mapping["runtime"]["sha"])
                != mapping["runtime"]["manifest_sha256"]):
            raise Refused("pinned profile runtime changed before diagnostic use")
        if (mapping.get("state") != "ready" or mapping.get("workspace") is None
                or instance.workspace_uid is None or instance.workspace_gid is None):
            raise Refused("selected profile must be assigned and ready")
        marker_digest = _read_owner_marker(
            mapping["owner_uid"], args.profile, args.acknowledge_disposable_vm)
        _assert_profile_stopped(control, instance)
        production_unit, production_dropin = _capture_actual_production_unit(control, instance)
        manager_snapshot = _capture_manager_mount_snapshot()
        production_properties = _get_systemd_properties(instance.workspace_unit)
        validate_production_effective_properties(
            production_properties, production_unit=production_unit,
            dropin=production_dropin, instance=instance)
        workspace = control._workspace_policy(instance)
        source = _capture_source_state(control, workspace)
        source["owner_marker_sha256"] = marker_digest
        token = os.urandom(12).hex()
        run_dir = _prepare_evidence_root(token)
        _write_private_file(run_dir / "production-workspace.unit", production_unit)
        _write_private_file(run_dir / "production-workspace.dropin", production_dropin)
        _write_private_file(run_dir / MANAGER_MOUNTINFO_NAME,
                            manager_snapshot.mountinfo)
        worker_source = pathlib.Path(__file__).read_bytes()
        runner_path = run_dir / "worker.py"
        _write_private_file(runner_path, worker_source)
        if hashlib.sha256(worker_source).hexdigest() != source["diagnostic_sha256"]:
            raise Refused("diagnostic source changed while preparing the private worker")
        units = build_diagnostic_units(
            production_unit, production_dropin, token=token, profile=args.profile,
            vm_name=args.acknowledge_disposable_vm, runner_path=runner_path,
            run_dir=run_dir, instance=instance, control=control,
            manager_mountinfo_sha256=manager_snapshot.sha256,
            manager_mount_namespace=manager_snapshot.namespace)
        for unit in units:
            _write_private_file(run_dir / "units" / f"{unit.variant.lower()}-source.unit",
                                unit.unit_bytes)
            _install_private_unit(unit, run_dir, installed)
            _check_sigterm_requested()
        reload_result = _systemctl(["daemon-reload"], timeout=15)
        if reload_result.returncode != 0:
            raise Refused("systemd did not load the private diagnostic units")
        manager_reloaded = True
        _check_sigterm_requested()

        prestart_properties = []
        for unit in units:
            properties = _get_systemd_properties(unit.unit_name)
            validate_effective_properties(
                production_properties, properties, unit=unit, run_dir=run_dir,
                expected_state="inactive")
            _assert_dependency_prerequisites(properties)
            prestart_properties.append(properties)
        compare_effective_ab(prestart_properties[0], prestart_properties[1])

        variant_results: list[dict[str, Any] | None] = []
        for unit in units:
            _check_sigterm_requested()
            for record in installed:
                if record["unit_name"] == unit.unit_name:
                    # From this point the start path may issue its systemctl
                    # request, so recovery must treat unit state as uncertain.
                    record["start_attempted"] = True
            result = _run_variant(control, workspace, instance, unit,
                                  production_properties, run_dir,
                                  args.acknowledge_disposable_vm)
            variant_results.append(result)
            attempt = result.get("attempt")
            if (not result.get("start_succeeded") or result.get("properties") is None
                    or not isinstance(attempt, dict)
                    or attempt.get("attempt_status") not in {
                        "mount-failed", "mounted-and-verified"}):
                break
            if len(variant_results) == 2:
                compare_effective_ab(variant_results[0]["properties"], result["properties"])
                for completed in variant_results:
                    completed["ab_comparison_succeeded"] = True

        while len(variant_results) < 2:
            variant_results.append(None)
        a_result, b_result = variant_results
        classification = _result_classification(a_result, b_result)
        reports = []
        for unit, result in zip(units, (a_result, b_result)):
            attempt = result.get("attempt") if result else None
            evidence = result.get("evidence") if result else None
            if not isinstance(attempt, dict):
                attempt = {"attempt_status": "unknown", "stage": "wrapper-protocol",
                           "syscall": "unknown", "errno": None}
            if not isinstance(evidence, dict):
                evidence = {}
            report = _public_report(
                token=token, variant=unit.variant, profile=args.profile,
                runtime_sha=mapping["runtime"]["sha"], unit=unit, attempt=attempt,
                evidence=evidence,
                properties=result.get("properties") if result else None,
                source=source,
                kernel_warning=result.get("kernel_warning", _kernel_warning_unavailable()) if result
                else _kernel_warning_unavailable(),
                classification=classification)
            _write_json_private(run_dir / unit.variant.lower() / "report.json", report)
            reports.append(report)
        comparison = {
            "schema": 1, "designation": LABEL, "qualification": NOT_QUALIFICATION,
            "evidence_id": token, "profile": args.profile,
            "comparison_classification": classification,
            "interpretation": "differential only; not a causal finding or qualification",
            "A": reports[0]["attempt_status"], "B": reports[1]["attempt_status"],
        }
        _write_json_private(run_dir / "comparison.json", comparison)
        final_public = {"comparison": comparison, "reports": reports}
        _check_sigterm_requested()
        return 0, final_public
    finally:
        cleanup_error = _finish_orchestration(
            installed=installed, manager_reloaded=manager_reloaded, control=control,
            workspace=locals().get("workspace"),
            lock_fds=(sha_fd, operation_fd, maintenance_fd, code_fd),
            previous_sigterm=previous_sigterm,
            sigterm_handler_installed=sigterm_handler_installed)
        if cleanup_error is not None:
            raise Refused("exact diagnostic unit cleanup could not be verified") from cleanup_error


def _parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", action="store_true",
                        help="explicitly authorize the disposable-VM comparison")
    parser.add_argument("--profile", help="assigned, stopped disposable profile name")
    parser.add_argument("--acknowledge-disposable-vm", metavar="NAME",
                        help="must exactly match the owner-created expiring host marker")
    parser.add_argument("--unit-worker", action="store_true",
                        help="internal documented systemd-only worker invocation")
    parser.add_argument("--vm-name", help=argparse.SUPPRESS)
    parser.add_argument("--run-token", help=argparse.SUPPRESS)
    parser.add_argument("--evidence-dir", help=argparse.SUPPRESS)
    parser.add_argument("--manager-mountinfo-sha256", help=argparse.SUPPRESS)
    parser.add_argument("--manager-mount-namespace", help=argparse.SUPPRESS)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    try:
        args = _parse_args(argv)
        if args.unit_worker:
            if (args.run or args.acknowledge_disposable_vm or not args.profile
                    or not args.vm_name or not args.run_token or not args.evidence_dir
                    or not args.manager_mountinfo_sha256
                    or not args.manager_mount_namespace):
                return 2
            return _unit_worker(args)
        if not args.run:
            print(json.dumps({"result": "NOT_RUN",
                              "designation": LABEL,
                              "requirement": "--run and --acknowledge-disposable-vm NAME"},
                             sort_keys=True, separators=(",", ":")))
            return 2
        status, report = _run_authorized(args)
        if report is not None:
            print(json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=True))
        return status
    except BaseException:  # noqa: BLE001 - never expose raw exception/evidence to logs
        # Refusals and unexpected failures never print exception text, raw unit
        # bytes, mountinfo, or journal messages to stdout/stderr.
        print(json.dumps({"result": "REFUSED", "designation": LABEL},
                         sort_keys=True, separators=(",", ":")))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Shared owner/CI acceptance for the fixed production systemd VM."""

from __future__ import annotations

import grp
import hashlib
import importlib.util
import ipaddress
import json
import os
import pathlib
import pwd
import re
import shlex
import socket
import stat
import subprocess
import sys
import tempfile
import time
import uuid

UNIT = "little-mester-vm.service"
PROXY_UNIT = "little-mester-vm-proxy.service"
WORKSPACE_UNIT = "little-mester-vm-workspace.service"
METRICS_UNIT = "little-mester-vm-metrics.service"
SYSTEM_UNITS = (UNIT, PROXY_UNIT, WORKSPACE_UNIT, METRICS_UNIT)
SYSTEM_RUNTIME_ASSETS = (
    "system-vm.py", "cloud-init-status.py", "guest-compatibility.py",
    "system-vm-workspace.py", "system-vm-metrics.py", "parent-metrics.py",
    "parent-metrics-collect.py", "guest-opencode-preferences.py",
    "guest-bootstrap.py", "host-metrics-contract.py",
    "parent-qemu.py", "parent-provision.py",
    "parent-session-contract.py", "guest-user-dirs.py", "proxy.py",
    "browser-auth-session.py", "callback-listener.py",
)
_POLICY_DIAGNOSTIC_LIMIT = 4096
_EFFECTIVE_COMMAND_PROPERTIES = frozenset({
    "ExecStart", "ExecStartPre", "ExecStartPost", "ExecStop", "ExecStopPost",
})
_EFFECTIVE_DIAGNOSTIC_PROPERTIES = frozenset({
    "effective-properties", "FragmentPath", "DropInPaths", "Conditions",
    "User", "Group", "ProtectSystem", "NoNewPrivileges", "DevicePolicy",
    "NeedDaemonReload", "ExecStart", "ExecStartPre", "ExecStartPost", "ExecStop",
    "ExecStopPost", "Requires", "BindsTo", "SupplementaryGroups", "ProtectHome",
    "NoExecPaths", "ExecPaths", "ReadWritePaths", "BindPaths", "BindReadOnlyPaths",
    "RestrictAddressFamilies", "RuntimeDirectory", "TimeoutStartUSec", "UMask",
})
_FIXED_FRAGMENT_PATHS = {
    UNIT: "/etc/systemd/system/little-mester-vm.service",
    PROXY_UNIT: "/etc/systemd/system/little-mester-vm-proxy.service",
    WORKSPACE_UNIT: "/etc/systemd/system/little-mester-vm-workspace.service",
    METRICS_UNIT: "/etc/systemd/system/little-mester-vm-metrics.service",
}
_FIXED_GUARD_PATHS = {
    unit: f"/etc/systemd/system/{unit}.d/90-code-update-guard.conf"
    for unit in SYSTEM_UNITS
}
_WORKSPACE_DROPIN_PATH = "/etc/systemd/system/little-mester-vm-workspace.service.d/20-workspace.conf"
_CONTROL_MANIFEST_PATH = "/usr/libexec/little-mester-vm/control-manifest.json"
_PROFILE_CONTROL_HELPER = "/usr/libexec/little-mester-vm/profile-control"
_PROFILE_CONTROL_API = 3
_PROFILE_GUARD_PATHS = {
    unit: f"/etc/systemd/system/{unit}.d/95-profile-exclusion.conf"
    for unit in SYSTEM_UNITS
}
_PROFILE_GUARD_BYTES = (
    b"[Service]\nExecStartPre=+/usr/bin/python3 -I "
    b"/usr/libexec/little-mester-vm/profile-control singleton-start-guard\n")
CONFIG = pathlib.Path("/etc/little-mester-vm")
DISK = "/var/lib/little-mester-vm/disk.qcow2"
GUEST_PERSISTENCE_STATE = "/home/mester/.local/state"
GUEST_PERSISTENCE_MARKER_SCRIPT = r'''import os,stat,sys
ROOT_PATH = "/"
SYSFS_ROOT = "/sys"
action,name,expected=sys.argv[1:4]
def require(value,reason):
 if not value: raise SystemExit(reason)
require("/" not in name and name not in ("",".",".."),"name")
uid=os.getuid()
flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW
fds=[os.open(ROOT_PATH,flags)]
try:
 for component in ("home","mester",".local","state"):
  fd=os.open(component,flags,dir_fd=fds[-1]); info=os.fstat(fd); mode=stat.S_IMODE(info.st_mode)
  require(stat.S_ISDIR(info.st_mode),"dir_type")
  if component=="home": require(not mode&0o022,"mode")
  elif component=="mester": require(info.st_uid==uid and not mode&0o022,"home_id")
  elif component in (".local","state"):
   require(info.st_uid==uid and mode==0o700,"state_id")
  fds.append(fd)
 root_fd,state_fd=fds[0],fds[-1]
 root_info,state_info=os.fstat(root_fd),os.fstat(state_fd)
 def mount_id(fd):
  with open("/proc/self/fdinfo/%d"%fd,encoding="ascii") as stream:
   for line in stream:
    if line.startswith("mnt_id:"): return int(line.split()[1])
  raise SystemExit("mnt_id")
 root_mount_id=mount_id(root_fd)
 require(mount_id(state_fd)==root_mount_id and state_info.st_dev==root_info.st_dev,"mount")
 mount_type=None
 with open("/proc/self/mountinfo",encoding="ascii") as stream:
  for line in stream:
   fields=line.split()
   if fields and fields[0]==str(root_mount_id):
    mount_type=line.split(" - ",1)[1].split()[0]; break
  require(mount_type is not None and mount_type!="virtiofs","fs")
 major,minor=os.major(root_info.st_dev),os.minor(root_info.st_dev)
 block=os.path.realpath(SYSFS_ROOT+"/dev/block/%d:%d"%(major,minor))
 require(os.path.exists(block),"block")
 if os.path.exists(os.path.join(block,"partition")): block=os.path.dirname(block)
 driver=os.path.realpath(os.path.join(block,"device","driver"))
 require(os.path.basename(driver)=="virtio_blk","driver")
 def valid_marker(fd):
  info=os.fstat(fd)
  return (stat.S_ISREG(info.st_mode) and info.st_uid==uid
          and stat.S_IMODE(info.st_mode)==0o600 and info.st_dev==state_info.st_dev
          and mount_id(fd)==root_mount_id)
 if action=="create":
  marker_fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=state_fd)
  try:
   require(valid_marker(marker_fd),"new_id")
   view=memoryview(expected.encode("ascii"))
   while view:
    count=os.write(marker_fd,view); require(count>0,"short_write"); view=view[count:]
   os.fsync(marker_fd)
  finally: os.close(marker_fd)
  os.fsync(state_fd)
 elif action in ("verify","remove","remove-if-present"):
  try:
   marker_fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=state_fd)
  except FileNotFoundError:
   if action=="remove-if-present": raise SystemExit(0)
   raise
  try:
   info=os.fstat(marker_fd)
   require(valid_marker(marker_fd),"id")
   content=os.read(marker_fd,len(expected)+1)
   data=expected.encode("ascii")
   require(content==data or action=="remove-if-present" and data.startswith(content),"marker_content")
  finally: os.close(marker_fd)
  if action in ("remove","remove-if-present"):
   current=os.stat(name,dir_fd=state_fd,follow_symlinks=False)
   require((current.st_dev,current.st_ino)==(info.st_dev,info.st_ino)
            and stat.S_ISREG(current.st_mode),"changed")
   os.unlink(name,dir_fd=state_fd); os.fsync(state_fd)
 else: raise SystemExit("action")
finally:
 for fd in reversed(fds): os.close(fd)
'''


def _guest_persistence_marker_command(action: str, marker: str, expected: str) -> str:
    """Validate guest root storage and operate on one marker via verified dirfds."""
    if action not in {"create", "verify", "remove", "remove-if-present"}:
        raise ValueError("invalid guest persistence marker action")
    if pathlib.PurePosixPath(marker).name != marker or not marker.startswith(".lm-system-accept-"):
        raise ValueError("invalid guest persistence marker name")
    return "python3 -c " + shlex.quote(GUEST_PERSISTENCE_MARKER_SCRIPT) + " " + " ".join(
        shlex.quote(value) for value in (action, marker, expected))


class AcceptanceError(RuntimeError):
    safe_report_message = True


class ProfileStateUnavailable(AcceptanceError):
    """The fixed verifier refused a failed/transitional selected service state."""


class WorkspaceNoSyncCoherenceError(AcceptanceError):
    """A completed no-sync fixture did not retain the expected bytes."""


class WorkspaceNoSyncSecurityError(AcceptanceError):
    """A no-sync fixture violated its fixed type, identity, or confinement."""


class EffectivePropertiesError(AcceptanceError):
    def __init__(self, property_names: tuple[str, ...], properties: dict[str, str]):
        self.property_names = tuple(
            name if name in _EFFECTIVE_DIAGNOSTIC_PROPERTIES else "effective-properties"
            for name in property_names
        )
        self.properties = properties
        super().__init__("systemd returned duplicate effective property evidence")


def _safe_effective_observation(property_name: str, value: str) -> str:
    """Render only known values or fixed mismatch labels; never echo free-form config."""
    if property_name in _EFFECTIVE_COMMAND_PROPERTIES:
        return "MISMATCH (command details omitted)"
    if property_name in ("User", "Group"):
        if not value:
            return "<unset>"
        if re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", value):
            return value
        return "<unexpected identity>"
    allowed = {
        "ProtectSystem": {"no", "yes", "full", "strict"},
        "ProtectHome": {"no", "yes", "read-only", "tmpfs"},
        "NoNewPrivileges": {"yes", "no"},
        "DevicePolicy": {"auto", "closed", "strict"},
        "NeedDaemonReload": {"yes", "no"},
        "RestrictAddressFamilies": {"AF_INET", "AF_INET6", "AF_UNIX"},
    }.get(property_name)
    if allowed is not None:
        return value if value in allowed else "<unrecognized>"
    if property_name == "FragmentPath":
        if not value:
            return "<unset>"
        return value if value in _FIXED_FRAGMENT_PATHS.values() else "<unexpected fragment path>"
    if property_name == "DropInPaths":
        paths = set(value.split())
        guard = sum(path in paths for path in _FIXED_GUARD_PATHS.values())
        workspace = int(_WORKSPACE_DROPIN_PATH in paths)
        other = len(paths - set(_FIXED_GUARD_PATHS.values()) - {_WORKSPACE_DROPIN_PATH})
        return f"guard-paths={guard};workspace-path={workspace};other-paths={other}"
    if property_name == "Conditions":
        allowed = {"present", "missing", "conflicting", "lookup-failed",
                   "unavailable", "malformed/unsupported", "identity-mismatch",
                   "load-state-mismatch"}
        return value if value in allowed else "malformed/unsupported"
    if property_name == "effective-properties":
        return "malformed or duplicate property output"
    if property_name == "ExecStopPost":
        return value if value in ("", "-") else "MISMATCH (command details omitted)"
    if property_name == "NoExecPaths":
        return "/" if value == "/" else "MISMATCH (path details omitted)"
    if property_name == "SupplementaryGroups":
        return (f"control-group={'present' if 'lm-vm-control' in value.split() else 'missing'};"
                f"entries={len(value.split())}")
    if property_name in ("Requires", "BindsTo"):
        return f"dependency-list mismatch;entries={len(value.split())}"
    if property_name in ("ExecPaths", "ReadWritePaths", "ReadOnlyPaths"):
        return f"path-list mismatch;entries={len(value.split())}"
    if property_name == "RuntimeDirectory":
        if value == "little-mester-vm-metrics":
            return "private-metrics-runtime"
        if value == (
                "little-mester-vm-workspace little-mester-vm-workspace-share "
                "little-mester-vm-workspace-staging"):
            return "workspace-runtime-directories"
        return "unexpected"
    if property_name == "RuntimeDirectoryMode":
        return value if value == "0700" else "unexpected"
    if property_name == "TimeoutStartUSec":
        return value if value == "45s" else "unexpected"
    if property_name in ("BindPaths", "BindReadOnlyPaths"):
        entries = value.split()
        return (f"bind-list mismatch;entries={len(entries)};"
                f"fields={','.join(str(len(item.split(':'))) for item in entries[:8]) or '0'}")
    return "<unrecognized>"


def _parse_systemd_unit_object_path(output: str) -> str:
    """Validate the single object path returned by Manager.LoadUnit."""
    try:
        if not isinstance(output, str) or len(output.encode("utf-8", "strict")) > 512:
            raise ValueError
        body = output[:-1] if output.endswith("\n") else output
        match = re.fullmatch(
            r'o "/org/freedesktop/systemd1/unit/[A-Za-z0-9_]+"', body)
        if not match:
            raise ValueError
        return body[3:-1]
    except (ValueError, UnicodeError, TypeError) as error:
        raise AcceptanceError("systemd returned malformed unit object path") from error


def _expected_systemd_unit_object_path(unit: str) -> str:
    """Encode the fixed ASCII unit-name characters used by systemd's D-Bus path."""
    if not isinstance(unit, str) or not re.fullmatch(r"[A-Za-z0-9.-]+", unit):
        raise AcceptanceError("systemd unit identity is invalid")
    escaped = "".join(
        character if character.isascii() and character.isalnum()
        else f"_{ord(character):02x}"
        for character in unit
    )
    return f"/org/freedesktop/systemd1/unit/{escaped}"


def _parse_systemd_string_property_json(output: bytes) -> str:
    """Parse one bounded busctl JSON string property without accepting schema drift."""
    try:
        if not isinstance(output, bytes) or len(output) > 4096:
            raise ValueError
        text = output.decode("utf-8", "strict")

        def unique_object(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError
                result[key] = value
            return result

        def reject_constant(_value):
            raise ValueError

        document = json.loads(text, object_pairs_hook=unique_object,
                              parse_constant=reject_constant)
        if (not isinstance(document, dict) or set(document) != {"type", "data"}
                or document["type"] != "s" or not isinstance(document["data"], str)):
            raise ValueError
        return document["data"]
    except (ValueError, UnicodeError, TypeError, json.JSONDecodeError, RecursionError) as error:
        raise AcceptanceError("systemd returned malformed string property") from error


def _parse_effective_conditions_json(output: bytes) -> tuple[tuple[str, bool, bool, str, int], ...]:
    """Parse bounded busctl JSON Conditions output without accepting schema drift."""
    try:
        if not isinstance(output, bytes) or len(output) > 16384:
            raise ValueError
        text = output.decode("utf-8", "strict")

        def unique_object(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError
                result[key] = value
            return result

        def reject_constant(_value):
            raise ValueError

        document = json.loads(text, object_pairs_hook=unique_object,
                              parse_constant=reject_constant)
        if (not isinstance(document, dict) or set(document) != {"type", "data"}
                or document["type"] != "a(sbbsi)"
                or not isinstance(document["data"], list)
                or len(document["data"]) > 128):
            raise ValueError
        records = []
        for fields in document["data"]:
            if not isinstance(fields, list) or len(fields) != 5:
                raise ValueError
            kind, trigger, negate, parameter, result = fields
            if (not isinstance(kind, str) or type(trigger) is not bool
                    or type(negate) is not bool or not isinstance(parameter, str)
                    or type(result) is not int or not -(2**31) <= result < 2**31):
                raise ValueError
            records.append((kind, trigger, negate, parameter, result))
        return tuple(records)
    except (ValueError, UnicodeError, TypeError, json.JSONDecodeError, RecursionError) as error:
        raise AcceptanceError("systemd returned malformed effective Conditions") from error


def _maintenance_condition_state(conditions, marker: str) -> str:
    matches = [record for record in conditions if record[3] == marker]
    if not matches:
        return "missing"
    if len(matches) != 1 or matches[0][:3] != ("ConditionPathExists", False, True):
        return "conflicting"
    return "present"


def effective_maintenance_condition(unit: str) -> str:
    """Return the canonical state of the effective negated maintenance condition."""
    manager = "org.freedesktop.systemd1"
    manager_path = "/org/freedesktop/systemd1"
    try:
        path_bytes = run(
            ["/usr/bin/busctl", "--system", "call", manager, manager_path,
             "org.freedesktop.systemd1.Manager", "LoadUnit", "s", unit],
            operation="load effective systemd unit",
        ).stdout
    except AcceptanceError:
        return "lookup-failed"
    try:
        if not isinstance(path_bytes, bytes):
            return "malformed/unsupported"
        path_output = path_bytes.decode("utf-8", "strict")
        object_path = _parse_systemd_unit_object_path(path_output)
        if object_path != _expected_systemd_unit_object_path(unit):
            return "malformed/unsupported"
    except (AcceptanceError, UnicodeError):
        return "malformed/unsupported"

    def get_string_property_output(name: str) -> bytes:
        return run(
            ["/usr/bin/busctl", "--system", "--json=short", "get-property",
             manager, object_path, "org.freedesktop.systemd1.Unit", name],
            operation=f"read systemd unit {name}",
        ).stdout

    try:
        identity_output = get_string_property_output("Id")
    except AcceptanceError:
        return "unavailable"
    try:
        identity = _parse_systemd_string_property_json(identity_output)
    except AcceptanceError:
        return "malformed/unsupported"
    if identity != unit:
        return "identity-mismatch"

    try:
        load_state_output = get_string_property_output("LoadState")
    except AcceptanceError:
        return "unavailable"
    try:
        load_state = _parse_systemd_string_property_json(load_state_output)
    except AcceptanceError:
        return "malformed/unsupported"
    if load_state != "loaded":
        return "load-state-mismatch"

    try:
        output = run(
            ["/usr/bin/busctl", "--system", "--json=short", "get-property",
             manager, object_path, "org.freedesktop.systemd1.Unit", "Conditions"],
            operation="read effective systemd Conditions",
        ).stdout
    except AcceptanceError:
        return "unavailable"
    try:
        conditions = _parse_effective_conditions_json(output)
        return _maintenance_condition_state(conditions, f"{CONFIG}/code-update.in-progress")
    except AcceptanceError:
        return "malformed/unsupported"


def _render_effective_policy_mismatches(mismatches: list[dict[str, str]]) -> str:
    """Render deterministic, bounded records containing no arbitrary property text."""
    ordered = sorted(
        mismatches,
        key=lambda item: (SYSTEM_UNITS.index(item["unit"]), item["property"], item["expected"]),
    )
    safe = []
    for item in ordered:
        unit = item["unit"] if item["unit"] in SYSTEM_UNITS else "unknown-unit"
        prop = item["property"] if item["property"] in _EFFECTIVE_DIAGNOSTIC_PROPERTIES else "effective-properties"
        expected = item["expected"]
        if not re.fullmatch(r"[A-Za-z0-9_./:= <>-]{1,96}", expected):
            expected = "fixed policy value"
        safe.append({
            "unit": unit,
            "property": prop,
            "expected": expected,
            "observed": _safe_effective_observation(prop, item["observed"]),
        })

    included = []

    def serialize(omitted_count):
        payload = {"mismatch_count": len(safe), "omitted_count": 0,
                   "mismatches": included}
        payload["omitted_count"] = omitted_count
        rendered = "systemd_effective_mismatches=" + json.dumps(
            payload, sort_keys=True, separators=(",", ":"))
        return rendered

    for entry in safe:
        included.append(entry)
        rendered = serialize(len(safe) - len(included))
        if len(rendered.encode("utf-8")) > _POLICY_DIAGNOSTIC_LIMIT:
            included.pop()
            rendered = serialize(len(safe) - len(included))
            while len(rendered.encode("utf-8")) > _POLICY_DIAGNOSTIC_LIMIT and included:
                included.pop()
                rendered = serialize(len(safe) - len(included))
            return rendered
    else:
        rendered = serialize(0)
    return rendered


_STAGE_REPORTING_SPEC = importlib.util.spec_from_file_location(
    "system_acceptance_stage_reporting", pathlib.Path(__file__).with_name("vm-stage-reporting.py"))
if _STAGE_REPORTING_SPEC is None or _STAGE_REPORTING_SPEC.loader is None:
    raise RuntimeError("shared VM stage reporter is unavailable")
_STAGE_REPORTING = importlib.util.module_from_spec(_STAGE_REPORTING_SPEC)
_STAGE_REPORTING_SPEC.loader.exec_module(_STAGE_REPORTING)
StageTimer = _STAGE_REPORTING.StageTimer
Stage = _STAGE_REPORTING.Stage
_TUI_ACCEPTANCE_SPEC = importlib.util.spec_from_file_location(
    "system_acceptance_tui", pathlib.Path(__file__).with_name("tui-acceptance.py"))
if _TUI_ACCEPTANCE_SPEC is None or _TUI_ACCEPTANCE_SPEC.loader is None:
    raise RuntimeError("shared VM TUI acceptance is unavailable")
_TUI_ACCEPTANCE = importlib.util.module_from_spec(_TUI_ACCEPTANCE_SPEC)
_TUI_ACCEPTANCE_SPEC.loader.exec_module(_TUI_ACCEPTANCE)
_DIAGNOSTIC_OUTPUT_LIMIT = 1200


def _safe_output(value: bytes | str | None) -> str:
    return _STAGE_REPORTING.sanitize_output(value, limit=_DIAGNOSTIC_OUTPUT_LIMIT)


def run(argv: list[str], *, timeout: float = 30, capture: bool = True,
        operation: str = "fixed acceptance command", stream: bool = False,
        reporter=None, stage: Stage | None = None, progress_interval: float = 0,
        progress=None) -> subprocess.CompletedProcess:
    try:
        result = _STAGE_REPORTING.run_process(
            argv, timeout=timeout, capture=capture, stream=stream,
            output_limit=256 * 1024, reporter=reporter, stage=stage,
            operation=operation, progress_interval=progress_interval,
            progress=progress, env={**os.environ, "LC_ALL": "C"})
    except subprocess.TimeoutExpired as error:
        output = _safe_output(error.stderr)
        detail = f"; stderr={output}" if output else ""
        raise AcceptanceError(f"{operation} timed out after {timeout}s{detail}") from error
    except OSError as error:
        reason = error.strerror or type(error).__name__
        raise AcceptanceError(f"{operation} failed ({type(error).__name__}: {reason})") from error
    if result.returncode:
        output = _safe_output(result.stderr)
        detail = f"; stderr={output}" if output else ""
        raise AcceptanceError(f"{operation} failed (exit={result.returncode}){detail}")
    if capture and result.output_truncated:
        raise AcceptanceError(f"{operation} exceeded the bounded output capture")
    return result


def service_state(unit: str, *, timeout: float = 30) -> dict[str, str]:
    result = run(["/usr/bin/systemctl", "show", "--no-pager", "--property=LoadState",
                  "--property=ActiveState", "--property=SubState", "--property=MainPID",
                  "--property=Result", unit],
                 timeout=timeout)
    return dict(line.split("=", 1) for line in result.stdout.decode().splitlines() if "=" in line)


def _lifecycle_progress(units: tuple[str, ...]):
    """Return bounded state fields for the shared subprocess progress reporter."""
    field_names = ("vm_state", "proxy_state", "workspace_state", "metrics_state")
    last_journal = [-30.0]

    def collect(elapsed: float) -> dict[str, object]:
        fields: dict[str, object] = {"phase": "systemd-start"}
        for index, unit in enumerate(units):
            name = field_names[index] if index < len(field_names) else f"unit_{index}_state"
            try:
                state = service_state(unit, timeout=1)
                fields[name] = (state.get("ActiveState", "unknown") + "/"
                                + state.get("SubState", "unknown"))
                if index == 0:
                    fields["main_pid"] = int(state.get("MainPID", "0"))
            except (AcceptanceError, OSError, ValueError):
                fields[name] = "unavailable"
        if elapsed - last_journal[0] >= 30:
            last_journal[0] = elapsed
            try:
                journal = run(
                    ["/usr/bin/journalctl", "--no-pager", "-n", "60", "-o", "cat",
                     *[argument for unit in units for argument in ("-u", unit)]],
                    timeout=2, operation="read_guest_readiness_progress")
                for line in reversed(journal.stdout.decode("utf-8", "replace").splitlines()):
                    if not line.startswith("system_vm_stage="):
                        continue
                    try:
                        record = json.loads(line.partition("=")[2])
                    except (TypeError, json.JSONDecodeError):
                        continue
                    if (record.get("event") == "PROGRESS"
                            and record.get("label") == "guest_readiness_ssh"):
                        fields["guest_phase"] = record.get("phase", "unknown")
                        fields["guest_attempts"] = record.get("attempts", 0)
                        fields["guest_last"] = record.get("last", "unknown")
                        break
            except (AcceptanceError, OSError, ValueError, subprocess.SubprocessError):
                fields["guest_phase"] = "journal-unavailable"
        return fields

    return collect


def _verify_workspace_daemon_privileges() -> None:
    state = service_state(WORKSPACE_UNIT)
    if state.get("ActiveState") != "active":
        raise AcceptanceError("workspace daemon is not active for runtime privilege verification")
    try:
        pid = int(state.get("MainPID", "0"))
        if pid <= 1:
            raise ValueError("missing daemon PID")
        status = pathlib.Path(f"/proc/{pid}/status").read_text(encoding="ascii")
    except (OSError, UnicodeError, ValueError) as error:
        raise AcceptanceError("workspace daemon runtime privilege evidence is unavailable") from error
    values = {}
    for line in status.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            values[key] = value.strip()
    if values.get("NoNewPrivs") != "1":
        raise AcceptanceError("workspace daemon does not retain the required NoNewPrivs confinement")


def _effective_argv(value: str) -> tuple[str, str]:
    if (value.count("{ path=") != 1 or value.count("; argv[]=") != 1
            or value.count("; ignore_errors=") != 1):
        raise AcceptanceError("systemd returned multiple effective commands for a fixed operation")
    match = re.fullmatch(r"\{\s*path=([^ ;]+)\s*;\s*argv\[\]=(.*?)\s*;\s*ignore_errors=.*\}", value)
    if not match:
        raise AcceptanceError("systemd returned malformed effective command evidence")
    raw_argv = match.group(2)
    if not raw_argv.startswith(match.group(1)):
        raise AcceptanceError("effective systemd executable differs from its argv")
    # systemd's show format joins argv elements with spaces and does not retain
    # quoting for an argument that itself contains spaces. Compare its complete
    # serialization to the exact candidate argv, not a lossy shlex split.
    return match.group(1), raw_argv


def _effective_argvs(value: str) -> tuple[tuple[str, str], ...]:
    """Parse the complete ordered systemd command list for multi-command properties."""
    pattern = re.compile(
        r"\{\s*path=([^ ;]+)\s*;\s*argv\[\]=(.*?)\s*;\s*ignore_errors=.*?\}")
    found = tuple(pattern.finditer(value))
    if (not found or value.count("{ path=") != len(found)
            or value.count("; argv[]=") != len(found)
            or value.count("; ignore_errors=") != len(found)):
        raise AcceptanceError("systemd returned malformed effective command-list evidence")
    previous_end = 0
    for match in found:
        if value[previous_end:match.start()].strip() not in ("", ";"):
            raise AcceptanceError("systemd returned extra effective command-list data")
        if not match.group(2).startswith(match.group(1)):
            raise AcceptanceError("effective systemd executable differs from its argv")
        previous_end = match.end()
    if value[previous_end:].strip():
        raise AcceptanceError("systemd returned trailing effective command-list data")
    return tuple((match.group(1), match.group(2)) for match in found)


def _parse_effective_properties(output: str) -> dict[str, str]:
    """Parse systemctl show output, retaining the ordered repeatable pre-start list."""
    values = {}
    duplicates = []
    for line in output.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key in values:
            if key != "ExecStartPre":
                duplicates.append(key)
            else:
                values[key] += " ; " + value
        else:
            values[key] = value
    if duplicates:
        raise EffectivePropertiesError(tuple(duplicates), values)
    return values


def disk_identity() -> tuple[int, int]:
    result = run(["/usr/bin/sudo", "-n", "/usr/bin/stat", "--format=%f:%d:%i", "--", DISK])
    match = re.fullmatch(rb"([0-9a-fA-F]+):([0-9]+):([0-9]+)\n", result.stdout)
    if not match or not stat.S_ISREG(int(match.group(1), 16)):
        raise AcceptanceError("fixed VM disk is missing or is not a regular file; preserving state")
    return int(match.group(2)), int(match.group(3))


def _mark(progress, name: str, **evidence) -> None:
    if progress is not None:
        progress(name, **evidence)


def render_workspace_unit_template(payload: bytes, *, owner: str, owner_group: str) -> bytes:
    """Render the owner argument; the finite bootstrap itself runs as root."""
    markers = ((b"@LM_VM_OWNER@", owner, 1),
               (b"@LM_VM_OWNER_GROUP@", owner_group, 0))
    for marker, value, count in markers:
        if payload.count(marker) != count:
            raise AcceptanceError("candidate workspace unit identity marker is ambiguous")
        try:
            encoded = value.encode("ascii")
        except UnicodeEncodeError as error:
            raise AcceptanceError("candidate workspace unit identity is not ASCII") from error
        payload = payload.replace(marker, encoded)
    return payload


def _unit_directive_value(unit_text: str, name: str) -> str:
    """Read one unambiguous fixed directive from a shipped unit template."""
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9]*", name):
        raise AcceptanceError("candidate systemd directive name is invalid")
    prefix = f"{name}="
    values = [line[len(prefix):] for line in unit_text.splitlines()
              if line.startswith(prefix)]
    if len(values) != 1 or not values[0]:
        raise AcceptanceError(f"candidate workspace unit has no unique {name} directive")
    return values[0]


def _control_manifest_guard_state() -> bool:
    manifest_path = pathlib.Path(_CONTROL_MANIFEST_PATH)
    try:
        manifest_fd = os.open(manifest_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        if any(pathlib.Path(path).exists() or pathlib.Path(path).is_symlink()
               for path in _PROFILE_GUARD_PATHS.values()):
            raise AcceptanceError("profile exclusion guard exists without its signed manifest")
        return False
    except OSError as error:
        raise AcceptanceError("profile exclusion manifest is unsafe or unavailable") from error
    try:
        info = os.fstat(manifest_fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o644 or info.st_nlink != 1
                or info.st_size > 16384):
            raise AcceptanceError("profile exclusion manifest has unsafe metadata")
        raw = bytearray()
        while block := os.read(manifest_fd, 4096):
            raw.extend(block)
            if len(raw) > 16384:
                raise AcceptanceError("profile exclusion manifest exceeds its fixed bound")
        current = os.stat(manifest_path, follow_symlinks=False)
        if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
            raise AcceptanceError("profile exclusion manifest changed during verification")
    finally:
        os.close(manifest_fd)

    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise AcceptanceError("profile exclusion manifest has duplicate keys")
            result[key] = value
        return result

    try:
        manifest = json.loads(bytes(raw), object_pairs_hook=unique_pairs)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise AcceptanceError("profile exclusion manifest is malformed") from error

    def read_asset(path: pathlib.Path, *, mode: int, limit: int) -> bytes:
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError as error:
            raise AcceptanceError(f"protected profile guard asset is unavailable: {path.name}") from error
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                    or stat.S_IMODE(info.st_mode) != mode or info.st_nlink != 1
                    or info.st_size > limit):
                raise AcceptanceError(f"protected profile guard asset is unsafe: {path.name}")
            data = bytearray()
            while block := os.read(fd, min(4096, limit + 1 - len(data))):
                data.extend(block)
                if len(data) > limit:
                    raise AcceptanceError(f"protected profile guard asset is oversized: {path.name}")
            current = os.stat(path, follow_symlinks=False)
            if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
                raise AcceptanceError(f"protected profile guard asset changed: {path.name}")
            return bytes(data)
        finally:
            os.close(fd)

    helper_bytes = read_asset(pathlib.Path(_PROFILE_CONTROL_HELPER), mode=0o755, limit=2 * 1024 * 1024)
    helper_digest = hashlib.sha256(helper_bytes).hexdigest()
    guard_digest = hashlib.sha256(_PROFILE_GUARD_BYTES).hexdigest()
    expected = {
        "schema_version": 1,
        "helper_api": _PROFILE_CONTROL_API,
        "helper": {"path": _PROFILE_CONTROL_HELPER, "sha256": helper_digest},
        "guards": {
            unit: {"path": path, "sha256": guard_digest}
            for unit, path in sorted(_PROFILE_GUARD_PATHS.items())
        },
    }
    if manifest != expected:
        raise AcceptanceError("profile exclusion manifest does not bind the installed helper and four guards")
    for path in _PROFILE_GUARD_PATHS.values():
        actual = read_asset(pathlib.Path(path), mode=0o644, limit=4096)
        if actual != _PROFILE_GUARD_BYTES or hashlib.sha256(actual).hexdigest() != guard_digest:
            raise AcceptanceError("profile exclusion guard differs from its signed manifest")
    return True


def _optional_workspace_assignment(workspace_policy, *, uid: int,
                                   required: bool):
    """Allow only a truly absent assignment for static, stopped layout checks."""
    try:
        os.lstat(workspace_policy.ASSIGNMENT)
    except FileNotFoundError:
        if required:
            raise AcceptanceError(
                "owner acceptance requires an explicit fixed-system workspace assignment")
        return None
    except OSError as error:
        raise AcceptanceError("workspace assignment cannot be inspected safely") from error
    try:
        return workspace_policy.read_assignment(workspace_policy.ASSIGNMENT, uid=uid)
    except (workspace_policy.Refused, OSError) as error:
        raise AcceptanceError("workspace assignment is unavailable or invalid") from error


def _load_workspace_policy(root: pathlib.Path):
    spec = importlib.util.spec_from_file_location(
        "verify_system_vm_workspace", root / "lib/vm/system-vm-workspace.py")
    if spec is None or spec.loader is None:
        raise AcceptanceError("workspace assignment verifier is unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def verify(root: pathlib.Path, progress=None, *,
           require_workspace: bool = False) -> tuple[dict[str, str], dict[str, str]]:
    """Read-only verification: never starts, stops, installs, or repairs anything."""
    manager = run(["/usr/bin/systemctl", "show", "--property=Version", "--value"], timeout=5)
    if not manager.stdout.strip():
        raise AcceptanceError("system service manager is unavailable")
    kvm = os.stat("/dev/kvm", follow_symlinks=False)
    kvm_group = grp.getgrnam("kvm")
    if not stat.S_ISCHR(kvm.st_mode) or kvm.st_gid != kvm_group.gr_gid or stat.S_IMODE(kvm.st_mode) & 0o060 != 0o060:
        raise AcceptanceError("/dev/kvm is not group-readable/writable by the existing kvm group")
    for user, group in (("lm-vm", "lm-vm"), ("lm-vm-proxy", "lm-vm-proxy")):
        account = pwd.getpwnam(user)
        if (not 1 <= account.pw_uid < 1000 or account.pw_gid != grp.getgrnam(group).gr_gid
                or account.pw_shell != "/usr/sbin/nologin"):
            raise AcceptanceError(f"fixed service identity does not match policy: {user}")
    states = tuple(service_state(unit) for unit in SYSTEM_UNITS)
    if any(item.get("LoadState") != "loaded" for item in states):
        raise AcceptanceError("all fixed production systemd units must already be loaded")
    # Validate the immutable installed runtime and protected disk identity without mutation.
    runtime = pathlib.Path("/usr/lib/little-mester-vm")
    for name in SYSTEM_RUNTIME_ASSETS:
        path = runtime / name
        info = os.lstat(path)
        if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o022):
            raise AcceptanceError(f"deployed runtime asset is not protected: {name}")
        if path.read_bytes() != (root / "lib/vm" / name).read_bytes():
            raise AcceptanceError(f"deployed runtime asset differs from the installed candidate: {name}")
    for source, destination, mode in (
             ("systemd/little-mester-vm.service", "/etc/systemd/system/little-mester-vm.service", 0o644),
             ("systemd/little-mester-vm-proxy.service", "/etc/systemd/system/little-mester-vm-proxy.service", 0o644),
              ("systemd/little-mester-vm-workspace.service", "/etc/systemd/system/little-mester-vm-workspace.service", 0o644),
              ("systemd/little-mester-vm-metrics.service", "/etc/systemd/system/little-mester-vm-metrics.service", 0o644),
              ("systemd/little-mester-vm.service.d/90-code-update-guard.conf", "/etc/systemd/system/little-mester-vm.service.d/90-code-update-guard.conf", 0o644),
              ("systemd/little-mester-vm-proxy.service.d/90-code-update-guard.conf", "/etc/systemd/system/little-mester-vm-proxy.service.d/90-code-update-guard.conf", 0o644),
              ("systemd/little-mester-vm-workspace.service.d/90-code-update-guard.conf", "/etc/systemd/system/little-mester-vm-workspace.service.d/90-code-update-guard.conf", 0o644),
              ("systemd/little-mester-vm-metrics.service.d/90-code-update-guard.conf", "/etc/systemd/system/little-mester-vm-metrics.service.d/90-code-update-guard.conf", 0o644),
             ("sudoers/little-mester-vm", "/etc/sudoers.d/little-mester-vm", 0o440)):
        target = pathlib.Path(destination)
        if destination.endswith("sudoers.d/little-mester-vm"):
            metadata = run(["/usr/bin/sudo", "-n", "/usr/bin/stat",
                            "--format=%f:%u:%g:%h", "--", destination]).stdout
            match = re.fullmatch(rb"([0-9a-fA-F]+):0:0:1\n", metadata)
            if not match:
                raise AcceptanceError("deployed sudoers metadata is unsafe")
            mode_bits = int(match.group(1), 16)
            if not stat.S_ISREG(mode_bits) or stat.S_IMODE(mode_bits) != mode:
                raise AcceptanceError("deployed sudoers type or mode is unsafe")
        else:
            info = os.lstat(target)
            if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
                    or info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode) != mode
                    or info.st_nlink != 1):
                raise AcceptanceError(f"deployed production asset metadata is unsafe: {source}")
        expected = (root / source).read_bytes()
        if source == "systemd/little-mester-vm-workspace.service":
            owner_info = pwd.getpwuid(os.getuid())
            expected = render_workspace_unit_template(
                expected, owner=owner_info.pw_name,
                owner_group=grp.getgrgid(owner_info.pw_gid).gr_name)
        if destination.endswith("sudoers.d/little-mester-vm"):
            actual = run(["/usr/bin/sudo", "-n", "/usr/bin/cat", "--", destination]).stdout
        else:
            actual = target.read_bytes()
        if actual != expected:
            raise AcceptanceError(f"deployed production asset differs from candidate: {source}")
    for name in ("package.json", "tui.tsx"):
        source = root / "agent/opencode/plugins/little-mester-exit-confirm" / name
        target = runtime / "plugins" / name
        info = os.lstat(target)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o644 or target.read_bytes() != source.read_bytes()):
            raise AcceptanceError(f"deployed OpenCode plugin differs from candidate: {name}")
    for name in ("package.json", "tui.tsx", "metrics-endpoint.js", "metrics-endpoint.d.ts",
                 "metrics-state.js", "metrics-state.d.ts"):
        source = root / "agent/opencode/plugins/host-metrics-tui" / name
        target = runtime / "host-metrics-tui" / name
        info = os.lstat(target)
        if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o644 or target.read_bytes() != source.read_bytes()):
            raise AcceptanceError(f"deployed host metrics plugin differs from candidate: {name}")
    workspace_policy = _load_workspace_policy(root)
    assignment = _optional_workspace_assignment(
        workspace_policy, uid=os.getuid(), required=require_workspace)
    profile_guard_installed = _control_manifest_guard_state()
    properties = {}
    property_errors = {}
    for unit in SYSTEM_UNITS:
        output = run(["/usr/bin/systemctl", "show", "--no-pager",
                      "--property=FragmentPath", "--property=DropInPaths",
                      "--property=User", "--property=Group", "--property=ProtectSystem",
                      "--property=NoNewPrivileges", "--property=DevicePolicy",
                      "--property=NeedDaemonReload", "--property=ExecStart",
                       "--property=ExecStartPre", "--property=ExecStartPost", "--property=ExecStop",
                       "--property=ExecStopPost", "--property=ProtectHome",
                       "--property=RestrictAddressFamilies", "--property=ReadWritePaths",
                       "--property=ReadOnlyPaths", "--property=RuntimeDirectory",
                        "--property=RuntimeDirectoryMode", "--property=TimeoutStartUSec",
                        "--property=UMask",
                       "--property=BindPaths", "--property=BindReadOnlyPaths",
                       "--property=Requires", "--property=BindsTo", "--property=After",
                       "--property=SupplementaryGroups",
                       "--property=NoExecPaths", "--property=ExecPaths",
                      unit]).stdout.decode()
        try:
            properties[unit] = _parse_effective_properties(output)
        except EffectivePropertiesError as error:
            properties[unit] = error.properties
            property_errors[unit] = error
    vm_properties = properties[UNIT]
    proxy_properties = properties[PROXY_UNIT]
    workspace_properties = properties[WORKSPACE_UNIT]
    metrics_properties = properties[METRICS_UNIT]
    helper = ["/usr/bin/python3", "-I", "/usr/lib/little-mester-vm/system-vm.py",
              "locked-service"]
    expected_qemu_command = [*helper, "qemu"]
    expected_proxy = [*helper, "proxy"]
    owner_account = pwd.getpwuid(os.getuid() if assignment is None else assignment.uid)
    owner_name = owner_account.pw_name
    expected_workspace = [*helper, "workspace", f"--owner={owner_name}"]
    expected_metrics = [*helper, "metrics"]
    workspace_unit_template = (root / "systemd/little-mester-vm-workspace.service").read_text(
        encoding="utf-8")
    workspace_runtime_directories = _unit_directive_value(
        workspace_unit_template, "RuntimeDirectory")
    workspace_start_timeout = _unit_directive_value(
        workspace_unit_template, "TimeoutStartSec")
    workspace_start_post = shlex.split(_unit_directive_value(
        workspace_unit_template, "ExecStartPost"))
    guard_command = ["/usr/bin/flock", "--shared", "--nonblock",
                     "/etc/little-mester-vm/code-update.lock", "/usr/bin/true"]
    profile_guard_command = ["/usr/bin/python3", "-I", _PROFILE_CONTROL_HELPER,
                             "singleton-start-guard"]
    expected_pre = (["/usr/bin/python3", "-I", "/usr/lib/little-mester-vm/system-vm.py", "check"],
                    guard_command)
    expected_component_pre = (guard_command,)
    if profile_guard_installed:
        expected_pre = (*expected_pre, profile_guard_command)
        expected_component_pre = (*expected_component_pre, profile_guard_command)
    expected_unit_commands = {
        "ExecStart": expected_qemu_command,
        "ExecStartPre": expected_pre,
        "ExecStartPost": ["/usr/bin/python3", "-I", "/usr/lib/little-mester-vm/system-vm.py", "guest-ready"],
        "ExecStop": ["/usr/bin/python3", "-I", "/usr/lib/little-mester-vm/system-vm.py", "qmp-stop", "$MAINPID"],
    }
    expected_proxy_commands = {
        "ExecStart": expected_proxy,
        "ExecStartPre": expected_component_pre,
        "ExecStartPost": ["/usr/bin/python3", "-I", "/usr/lib/little-mester-vm/system-vm.py", "proxy-ready"],
    }
    expected_workspace_commands = {
        "ExecStart": expected_workspace,
        "ExecStartPre": expected_component_pre,
        "ExecStartPost": workspace_start_post,
    }
    expected_metrics_commands = {
        "ExecStart": expected_metrics,
        "ExecStartPre": expected_component_pre,
        "ExecStartPost": ["/usr/bin/python3", "-I",
                          "/usr/lib/little-mester-vm/system-vm.py", "metrics-ready"],
    }

    expected_dropins = {
        UNIT: "/etc/systemd/system/little-mester-vm.service.d/90-code-update-guard.conf",
        PROXY_UNIT: "/etc/systemd/system/little-mester-vm-proxy.service.d/90-code-update-guard.conf",
        WORKSPACE_UNIT: "/etc/systemd/system/little-mester-vm-workspace.service.d/90-code-update-guard.conf",
        METRICS_UNIT: "/etc/systemd/system/little-mester-vm-metrics.service.d/90-code-update-guard.conf",
    }
    workspace_dropin = "/etc/systemd/system/little-mester-vm-workspace.service.d/20-workspace.conf"
    mismatches = []
    condition_states = {}
    for unit in SYSTEM_UNITS:
        try:
            condition_states[unit] = effective_maintenance_condition(unit)
        except (AcceptanceError, ValueError, UnicodeError, TypeError):
            condition_states[unit] = "malformed/unsupported"

    def compare(unit, property_name, expected, observed, matches):
        if not matches:
            mismatches.append({"unit": unit, "property": property_name,
                               "expected": expected, "observed": observed})

    for unit, error in property_errors.items():
        for property_name in error.property_names:
            compare(unit, property_name, "unique effective property",
                    "duplicate property records", False)

    unit_properties = {
        UNIT: vm_properties, PROXY_UNIT: proxy_properties,
        WORKSPACE_UNIT: workspace_properties, METRICS_UNIT: metrics_properties,
    }
    for unit, unit_values in unit_properties.items():
        compare(unit, "FragmentPath", "fixed fragment path",
                unit_values.get("FragmentPath", ""),
                unit_values.get("FragmentPath") == _FIXED_FRAGMENT_PATHS[unit])
        expected_unit_dropins = {expected_dropins[unit]}
        if profile_guard_installed:
            expected_unit_dropins.add(_PROFILE_GUARD_PATHS[unit])
        if unit == WORKSPACE_UNIT and assignment is not None:
            expected_unit_dropins.add(workspace_dropin)
        compare(unit, "DropInPaths", "exact manifest-bound drop-in set",
                unit_values.get("DropInPaths", ""),
                set(unit_values.get("DropInPaths", "").split()) == expected_unit_dropins)
        compare(unit, "Conditions", "effective negated maintenance-marker condition",
                condition_states[unit], condition_states[unit] == "present")
        compare(unit, "NeedDaemonReload", "no", unit_values.get("NeedDaemonReload", ""),
                unit_values.get("NeedDaemonReload") == "no")

    expected_commands = {
        UNIT: expected_unit_commands,
        PROXY_UNIT: expected_proxy_commands,
        WORKSPACE_UNIT: expected_workspace_commands,
        METRICS_UNIT: expected_metrics_commands,
    }
    expected_command_labels = {
        "ExecStart": "fixed locked-service command",
        "ExecStartPre": "exact ordered pre-start commands",
        "ExecStartPost": "fixed post-start command",
        "ExecStop": "fixed stop command",
    }
    for unit, command_properties in expected_commands.items():
        for name, expected in command_properties.items():
            commands = expected if name == "ExecStartPre" else (expected,)
            wanted = tuple((command[0], " ".join(command)) for command in commands)
            try:
                matches = _effective_argvs(unit_properties[unit].get(name, "")) == wanted
            except AcceptanceError:
                matches = False
            compare(unit, name, expected_command_labels[name],
                    unit_properties[unit].get(name, ""), matches)

    if UNIT in unit_properties:
        for name, expected in (("User", "lm-vm"), ("Group", "lm-vm"),
                               ("ProtectSystem", "strict"), ("NoNewPrivileges", "yes"),
                               ("DevicePolicy", "closed")):
            observed = vm_properties.get(name, "")
            compare(UNIT, name, expected, observed, observed == expected)
        for property_name in ("Requires", "BindsTo"):
            observed = vm_properties.get(property_name, "")
            matches = all(name in observed for name in (PROXY_UNIT, WORKSPACE_UNIT, METRICS_UNIT))
            compare(UNIT, property_name, "includes proxy/workspace/metrics", observed, matches)
        observed = vm_properties.get("ExecStopPost", "")
        compare(UNIT, "ExecStopPost", "empty or -", observed, observed in ("", "-"))
        read_only = set(vm_properties.get("ReadOnlyPaths", "").split())
        compare(UNIT, "ReadOnlyPaths", "includes private metrics socket directory",
                vm_properties.get("ReadOnlyPaths", ""),
                "/run/little-mester-vm-metrics" in read_only)

    if PROXY_UNIT in unit_properties:
        for name, expected in (("User", "lm-vm-proxy"), ("Group", "lm-vm-proxy"),
                               ("NoNewPrivileges", "yes"), ("ProtectSystem", "strict")):
            observed = proxy_properties.get(name, "")
            compare(PROXY_UNIT, name, expected, observed, observed == expected)
        for name in ("ExecStop", "ExecStopPost"):
            observed = proxy_properties.get(name, "")
            compare(PROXY_UNIT, name, "empty or -", observed, observed in ("", "-"))

    if WORKSPACE_UNIT in unit_properties:
        workspace_checks = (
            ("User", "root bootstrap",
             workspace_properties.get("User", "") in ("", "root", "0")),
            ("Group", "lm-vm-control",
             workspace_properties.get("Group", "") == "lm-vm-control"),
            ("SupplementaryGroups", "empty",
             not workspace_properties.get("SupplementaryGroups", "").split()),
            ("ProtectHome", "tmpfs", workspace_properties.get("ProtectHome") == "tmpfs"),
            ("ProtectSystem", "strict", workspace_properties.get("ProtectSystem") == "strict"),
            ("BindReadOnlyPaths", "fixed read-only recursive runtime root",
             workspace_policy.effective_bind_paths_match(
                 workspace_properties.get("BindReadOnlyPaths", ""),
                 [(workspace_policy.RUNTIME_ROOT, workspace_policy.RUNTIME_ROOT)])),
            ("NoNewPrivileges", "yes", workspace_properties.get("NoNewPrivileges") == "yes"),
            ("NoExecPaths", "/", workspace_properties.get("NoExecPaths") == "/"),
            ("ExecPaths", "includes fixed executable paths",
             all(path in workspace_properties.get("ExecPaths", "")
                 for path in ("/usr/bin", "/usr/lib", "/usr/libexec", "/lib"))),
            ("ReadWritePaths", "includes workspace share",
             str(workspace_policy.SHARE_DIR) in workspace_properties.get("ReadWritePaths", "")),
        )
        for property_name, expected, matches in workspace_checks:
            compare(WORKSPACE_UNIT, property_name, expected,
                    workspace_properties.get(property_name, ""), matches)
        compare(WORKSPACE_UNIT, "RuntimeDirectory", "candidate workspace runtime directories",
                workspace_properties.get("RuntimeDirectory", ""),
                workspace_properties.get("RuntimeDirectory", "") == workspace_runtime_directories)
        compare(WORKSPACE_UNIT, "TimeoutStartUSec", "candidate workspace startup timeout",
                workspace_properties.get("TimeoutStartUSec", ""),
                workspace_properties.get("TimeoutStartUSec", "") == workspace_start_timeout)
        bind_value = workspace_properties.get("BindPaths", "")
        if assignment is None:
            bind_matches = bind_value in ("", "-")
            compare(WORKSPACE_UNIT, "BindPaths", "no workspace bind without an assignment",
                    bind_value, bind_matches)
            if states[2].get("ActiveState") != "inactive":
                compare(WORKSPACE_UNIT, "ActiveState", "inactive without an assignment",
                        states[2].get("ActiveState", ""), False)
        else:
            bind_matches = workspace_policy.effective_bind_paths_match(
                bind_value, [(assignment.path, workspace_policy.SHARE_DIR)])
            compare(WORKSPACE_UNIT, "BindPaths", "assigned source to fixed share (rbind)",
                    bind_value, bind_matches)

    if METRICS_UNIT in unit_properties:
        for name, expected in (("User", "lm-vm"), ("Group", "lm-vm"),
                               ("ProtectSystem", "strict"), ("NoNewPrivileges", "yes"),
                                ("DevicePolicy", "closed"),
                                ("RuntimeDirectory", "little-mester-vm-metrics"),
                                ("RuntimeDirectoryMode", "0700"),
                                ("UMask", "0177")):
            observed = metrics_properties.get(name, "")
            compare(METRICS_UNIT, name, expected, observed, observed == expected)
        families = set(metrics_properties.get("RestrictAddressFamilies", "").split())
        compare(METRICS_UNIT, "RestrictAddressFamilies", "AF_UNIX",
                metrics_properties.get("RestrictAddressFamilies", ""),
                families == {"AF_UNIX"})
        read_write = set(metrics_properties.get("ReadWritePaths", "").split())
        compare(METRICS_UNIT, "ReadWritePaths", "includes its private metrics runtime",
                metrics_properties.get("ReadWritePaths", ""),
                "/run/little-mester-vm-metrics" in read_write)

    dropin = pathlib.Path(workspace_dropin)
    if assignment is None:
        try:
            os.lstat(dropin)
        except FileNotFoundError:
            dropin_matches = True
        except OSError:
            dropin_matches = False
        else:
            dropin_matches = False
    else:
        try:
            dropin_info = os.lstat(dropin)
            dropin_matches = (stat.S_ISREG(dropin_info.st_mode)
                              and not stat.S_ISLNK(dropin_info.st_mode)
                              and dropin_info.st_uid == 0
                              and stat.S_IMODE(dropin_info.st_mode) == 0o644
                              and dropin_info.st_nlink == 1
                              and dropin.read_bytes()
                              == workspace_policy._systemd_bind_path(assignment.path).encode("utf-8"))
        except OSError:
            dropin_matches = False
    if not dropin_matches:
        compare(WORKSPACE_UNIT, "BindPaths", "exact protected assignment drop-in",
                "unexpected, unavailable, or differs from assignment",
                False)

    if mismatches:
        raise AcceptanceError(
            "effective loaded systemd VM properties differ from the protected unit policy; "
            + _render_effective_policy_mismatches(mismatches))
    metrics_service = service_state(METRICS_UNIT)
    if metrics_service.get("ActiveState") == "active":
        _metrics_socket_check(service_unit=METRICS_UNIT)
    identity = disk_identity()
    _mark(progress, "deployed_candidate_verification",
          initial_vm_state=states[0], initial_proxy_state=states[1],
          disk_identity={"device": identity[0], "inode": identity[1]})
    print("system_vm_gate=deployed_candidate_verification:PASS")
    print(f"system_vm_verify=PASS disk_device={identity[0]} disk_inode={identity[1]}")
    return states[0], states[1]


def accept_workspace(root: pathlib.Path, progress=None) -> int:
    """Qualify the production workspace service without starting the VM or guest."""
    verify(root, progress=progress, require_workspace=True)
    before = {unit: service_state(unit) for unit in SYSTEM_UNITS}
    active = [before[unit].get("ActiveState") == "active" for unit in SYSTEM_UNITS]
    if all(active):
        if any(int(before[unit].get("MainPID", "0")) <= 1 for unit in SYSTEM_UNITS):
            raise AcceptanceError("active workspace lifecycle has an invalid MainPID")
        started_here = False
        workspace_pid = before[WORKSPACE_UNIT]["MainPID"]
    elif not any(active) and all(
            before[unit].get("ActiveState") == "inactive"
            and before[unit].get("MainPID") == "0" for unit in SYSTEM_UNITS):
        started_here = True
        workspace_pid = None
    else:
        raise AcceptanceError(
            "fixed VM lifecycle state is mixed or failed; preserving all services")

    workspace_policy = _load_workspace_policy(root)
    failure: BaseException | None = None
    cleanup_failure: BaseException | None = None
    try:
        if started_here:
            run(["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "start", WORKSPACE_UNIT],
                timeout=60, operation="start isolated workspace unit")
            workspace = _wait_active(WORKSPACE_UNIT, timeout=45,
                                     operation="wait for isolated workspace readiness")
            workspace_pid = workspace.get("MainPID")
            if workspace_pid is None or int(workspace_pid) <= 1:
                raise AcceptanceError("workspace service entered active state without its daemon PID")

        # Type=notify startup's root ExecStartPost has already proved namespace
        # confinement and the single-client accept loop. Never connect-probe it.
        _verify_workspace_daemon_privileges()
        workspace_policy.verify_service_socket()
        checked = {unit: service_state(unit) for unit in SYSTEM_UNITS}
        for unit in SYSTEM_UNITS:
            expected = (("active", workspace_pid) if unit == WORKSPACE_UNIT and started_here
                        else (before[unit].get("ActiveState"), before[unit].get("MainPID")))
            observed = (checked[unit].get("ActiveState"), checked[unit].get("MainPID"))
            if observed != expected:
                raise AcceptanceError(
                    f"workspace qualification changed the service state: {unit}")
    except BaseException as error:
        failure = error
    finally:
        if started_here:
            try:
                run(["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "stop", WORKSPACE_UNIT],
                    timeout=30, operation="stop isolated workspace unit")
                final = {unit: service_state(unit) for unit in SYSTEM_UNITS}
                for unit in SYSTEM_UNITS:
                    state = final[unit]
                    if (state.get("ActiveState") not in ("inactive", "failed")
                            or state.get("MainPID") != "0"):
                        raise AcceptanceError(
                            f"workspace-only cleanup left a unit active: {unit}")
                for unit in (UNIT, PROXY_UNIT, METRICS_UNIT):
                    if ((final[unit].get("ActiveState"), final[unit].get("MainPID"))
                            != (before[unit].get("ActiveState"), before[unit].get("MainPID"))):
                        raise AcceptanceError(
                            f"workspace-only cleanup changed an unrelated unit: {unit}")
                try:
                    os.lstat(workspace_policy.SOCKET)
                except FileNotFoundError:
                    pass
                else:
                    raise AcceptanceError(
                        "workspace socket remains after unit-only cleanup; preserving it")
                if failure is None and final[WORKSPACE_UNIT].get("ActiveState") != "inactive":
                    raise AcceptanceError("workspace unit did not return to inactive state")
            except BaseException as error:
                cleanup_failure = error

    if cleanup_failure is not None:
        raise AcceptanceError(
            "workspace-only qualification could not prove safe service cleanup") from cleanup_failure
    if failure is not None:
        raise failure
    final_workspace = service_state(WORKSPACE_UNIT)
    _mark(progress, "workspace_unit_qualification",
          workspace_unit_state=final_workspace,
          started_for_qualification=started_here,
          final_vm_state=service_state(UNIT), final_proxy_state=service_state(PROXY_UNIT))
    print("system_vm_gate=workspace_unit_qualification:PASS")
    print(f"system_vm_workspace_accept=PASS started_for_qualification={str(started_here).lower()}")
    return 0


def _wait_active(unit: str, timeout: int = 900, *,
                 operation: str = "wait for VM readiness") -> dict[str, str]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        state = service_state(unit)
        if state.get("ActiveState") == "active" and int(state.get("MainPID", "0")) > 1:
            return state
        if state.get("ActiveState") == "failed":
            raise AcceptanceError(f"{operation}: production unit entered failed state")
        time.sleep(1)
    raise AcceptanceError(f"{operation}: production unit readiness timed out after {timeout}s")


def _network_checks(vm: dict[str, str], *, ssh_port: int = 22222,
                    proxy_port: int = 32128, metrics_port: int = 32129,
                    metrics_socket: str = "/run/little-mester-vm-metrics/metrics.sock",
                    metrics_user: str = "lm-vm",
                    metrics_unit: str = METRICS_UNIT,
                    proxy_unit: str = PROXY_UNIT,
                    state_reader=service_state) -> None:
    pid = int(vm["MainPID"])
    argv = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ")
    required = (
        b"restrict=on",
        f"hostfwd=tcp:127.0.0.1:{ssh_port}-:22".encode("ascii"),
        f"guestfwd=tcp:10.0.2.100:3128-cmd:socat - TCP:127.0.0.1:{proxy_port}".encode("ascii"),
        f"guestfwd=tcp:10.0.2.100:19532-cmd:socat - UNIX-CONNECT:{metrics_socket}".encode("ascii"),
    )
    if any(value not in argv for value in required):
        raise AcceptanceError("QEMU network restrictions or loopback SSH forwarding differ")
    proxy = state_reader(proxy_unit)
    if proxy.get("ActiveState") != "active" or int(proxy.get("MainPID", "0")) <= 1:
        raise AcceptanceError("restricted egress proxy is not active")
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=2):
        pass
    listeners = run(["/usr/bin/ss", "-H", "-ltn"]).stdout
    if (f"127.0.0.1:{ssh_port}".encode("ascii") not in listeners
            or f"0.0.0.0:{ssh_port}".encode("ascii") in listeners
            or f"[::]:{ssh_port}".encode("ascii") in listeners
            or f"*:{ssh_port}".encode("ascii") in listeners):
        raise AcceptanceError("guest SSH forwarding is not bound exclusively to IPv4 loopback")
    if (f"127.0.0.1:{proxy_port}".encode("ascii") not in listeners
            or f"0.0.0.0:{proxy_port}".encode("ascii") in listeners
            or f"[::]:{proxy_port}".encode("ascii") in listeners
            or f"*:{proxy_port}".encode("ascii") in listeners):
        raise AcceptanceError("proxy listener is not loopback-only")
    _metrics_socket_check(metrics_socket, reserved_port=metrics_port,
                          service_user=metrics_user, service_unit=metrics_unit,
                          state_reader=state_reader)


def _metrics_socket_check(path: str = "/run/little-mester-vm-metrics/metrics.sock", *,
                          reserved_port: int = 32129,
                          service_user: str = "lm-vm",
                          service_unit: str = METRICS_UNIT,
                          state_reader=service_state) -> None:
    """Require successful production socket readiness without crossing its DAC boundary.

    The private metrics unit's ExecStartPost validates the socket type, owner,
    group, mode, link count, and live Unix connection as the service identity
    (or through the fixed root profile helper). An unprivileged owner/CI caller
    cannot lstat through the intentionally 0700 runtime directory, so acceptance
    consumes systemd's active-main-process result instead of bypassing that
    boundary with broader permissions.
    """
    try:
        groups = ",".join(str(group) for group in sorted(set(os.getgroups()))) or "-"
    except OSError:
        groups = "unavailable"
    caller = (f"uid={os.getuid()} euid={os.geteuid()} gid={os.getgid()} "
              f"egid={os.getegid()} groups={groups}")
    try:
        pwd.getpwnam(service_user)
        state = state_reader(service_unit)
        main_pid = int(state.get("MainPID", "0"))
    except (OSError, KeyError, ValueError) as error:
        raise AcceptanceError(
            f"private host metrics socket is unavailable: unit={service_unit!r} "
            f"socket={path!r} caller[{caller}]") from error
    if (state.get("ActiveState") != "active" or main_pid <= 1
            or state.get("Result") != "success"):
        raise AcceptanceError(
            f"private metrics readiness check has not passed: unit={service_unit!r} "
            f"socket={path!r} caller[{caller}]")
    listeners = run(["/usr/bin/ss", "-H", "-ltn"]).stdout
    if any(len(fields := line.split()) >= 4
           and fields[3].rsplit(":", 1)[-1] == str(reserved_port)
           for line in listeners.decode("ascii", "replace").splitlines()):
        raise AcceptanceError("host metrics history unexpectedly has a cross-profile TCP listener")


def host_metrics_contract_command() -> str:
    """Run the protected, checked-in guest metrics contract CLI."""
    return ("/usr/bin/python3 -I "
            "/usr/local/libexec/mester-vm-host-metrics-contract.py")



def direct_egress_blocked_command() -> str:
    """Return a bounded fixed guest probe for direct Internet bypass."""
    return ("python3 -c 'import socket; s=socket.socket(); s.settimeout(2); "
            "r=s.connect_ex((\"1.1.1.1\",443)); s.close(); assert r != 0'")


def guest_workspace_write_close_command(name: str, expected: str) -> str:
    """Create one exact workspace fixture in the guest and close without syncing."""
    if (type(name) is not str or re.fullmatch(r"[A-Za-z0-9._-]{1,128}", name) is None
            or name in (".", "..") or type(expected) is not str
            or not expected or len(expected.encode("ascii", "strict")) > 256):
        raise ValueError("workspace fixture name or content is outside its fixed bound")
    script = (
        "import os,stat\n"
        f"path='/workspace/{name}'\n"
        "fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)\n"
        "try:\n"
        " st=os.fstat(fd)\n"
        " if not stat.S_ISREG(st.st_mode) or st.st_uid!=1000 or st.st_gid!=1000 or stat.S_IMODE(st.st_mode)!=0o600:\n"
        "  raise PermissionError('unsafe guest workspace fixture identity')\n"
        f" view=memoryview({expected!r}.encode('ascii'))\n"
        " while view:\n"
        "  count=os.write(fd,view)\n"
        "  if count<=0: raise OSError('workspace fixture write made no progress')\n"
        "  view=view[count:]\n"
        "finally: os.close(fd)\n"
    )
    return "python3 -I -c " + shlex.quote(script)


def guest_workspace_read_assert_command(name: str, expected: str) -> str:
    """Open a fresh guest workspace FD and assert exact fixture identity/content."""
    if (type(name) is not str or re.fullmatch(r"[A-Za-z0-9._-]{1,128}", name) is None
            or name in (".", "..") or type(expected) is not str
            or not expected or len(expected.encode("ascii", "strict")) > 256):
        raise ValueError("workspace fixture name or content is outside its fixed bound")
    script = (
        "import os,stat\n"
        f"path='/workspace/{name}'\n"
        "fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)\n"
        "try:\n"
        " st=os.fstat(fd)\n"
        " data=os.read(fd,257)\n"
        " if not stat.S_ISREG(st.st_mode) or st.st_uid!=1000 or st.st_gid!=1000 or stat.S_IMODE(st.st_mode)!=0o600:\n"
        "  raise PermissionError('unsafe guest workspace fixture identity')\n"
        f" if data!={expected!r}.encode('ascii'): raise RuntimeError('workspace fixture content mismatch')\n"
        "finally: os.close(fd)\n"
    )
    return "python3 -I -c " + shlex.quote(script)


def _workspace_host_file_identity(path: pathlib.Path, *, owner_uid: int,
                                  owner_gid: int, expected: bytes) -> tuple[int, int]:
    info = os.lstat(path)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner_uid
            or info.st_gid != owner_gid or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1):
        raise WorkspaceNoSyncSecurityError(
            "workspace no-sync fixture has unsafe host metadata")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        opened = os.fstat(fd)
        if ((opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)
                or not stat.S_ISREG(opened.st_mode) or opened.st_uid != owner_uid
                or opened.st_gid != owner_gid or stat.S_IMODE(opened.st_mode) != 0o600
                or opened.st_nlink != 1):
            raise WorkspaceNoSyncSecurityError(
                "workspace no-sync fixture host identity changed")
        if os.read(fd, 257) != expected:
            raise WorkspaceNoSyncCoherenceError(
                "workspace no-sync fixture host readback differed")
    finally:
        os.close(fd)
    return info.st_dev, info.st_ino


def _workspace_immediate_no_sync_guest_exec(
        context: object, command: str, *, operation: str) -> None:
    if context is not None:
        raise ValueError("singleton workspace probe does not accept guest context")
    _guest_ssh(command, operation=operation)


def workspace_immediate_no_sync_probe(workspace: pathlib.Path, *, owner_uid: int,
                                      owner_gid: int, guest_exec=None,
                                      guest_context: object = None) -> None:
    """Prove both write/close/new-open directions without fsync or retry."""
    if guest_exec is None:
        if guest_context is not None:
            raise ValueError("guest context requires an explicit workspace executor")
        guest_exec = _workspace_immediate_no_sync_guest_exec
    workspace = pathlib.Path(workspace)
    host_name = ".lm-workspace-host-" + uuid.uuid4().hex
    guest_name = ".lm-workspace-guest-" + uuid.uuid4().hex
    host_path, guest_path = workspace / host_name, workspace / guest_name
    host_data = ("host-no-sync-" + uuid.uuid4().hex).encode("ascii")
    guest_data_text = "guest-no-sync-" + uuid.uuid4().hex
    guest_data = guest_data_text.encode("ascii")
    identities: dict[pathlib.Path, tuple[int, int]] = {}
    expected_contents = {host_path: host_data, guest_path: guest_data}
    primary: BaseException | None = None
    try:
        fd = os.open(host_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                     | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            os.fchown(fd, -1, owner_gid)
            os.fchmod(fd, 0o600)
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner_uid
                    or info.st_gid != owner_gid or stat.S_IMODE(info.st_mode) != 0o600):
                raise WorkspaceNoSyncSecurityError(
                    "workspace no-sync host fixture identity was unsafe")
            identities[host_path] = (info.st_dev, info.st_ino)
            view = memoryview(host_data)
            while view:
                count = os.write(fd, view)
                if count <= 0:
                    raise WorkspaceNoSyncCoherenceError(
                        "workspace no-sync host write made no progress")
                view = view[count:]
        finally:
            os.close(fd)
        _workspace_host_file_identity(
            host_path, owner_uid=owner_uid, owner_gid=owner_gid, expected=host_data)
        guest_exec(
            guest_context,
            guest_workspace_read_assert_command(host_name, host_data.decode("ascii")),
            operation="verify_workspace_host_write_close_without_sync")

        guest_exec(
            guest_context, guest_workspace_write_close_command(guest_name, guest_data_text),
            operation="verify_workspace_guest_write_close_without_sync")
        identities[guest_path] = _workspace_host_file_identity(
            guest_path, owner_uid=owner_uid, owner_gid=owner_gid, expected=guest_data)
    except BaseException as error:
        primary = error

    cleanup_errors = []
    for path in (host_path, guest_path):
        try:
            current = os.lstat(path)
        except FileNotFoundError:
            continue
        except OSError as error:
            cleanup_errors.append(type(error).__name__)
            continue
        identity = identities.get(path)
        if identity is None:
            try:
                identity = _workspace_host_file_identity(
                    path, owner_uid=owner_uid, owner_gid=owner_gid,
                    expected=expected_contents[path])
                identities[path] = identity
            except FileNotFoundError:
                continue
            except (OSError, AcceptanceError) as error:
                cleanup_errors.append(type(error).__name__)
                continue
        if (identity is None or not stat.S_ISREG(current.st_mode)
                or current.st_uid != owner_uid or current.st_gid != owner_gid
                or stat.S_IMODE(current.st_mode) != 0o600 or current.st_nlink != 1
                or (current.st_dev, current.st_ino) != identity):
            cleanup_errors.append("identity-mismatch")
            continue
        try:
            os.unlink(path)
        except OSError as error:
            cleanup_errors.append(type(error).__name__)
    if primary is not None:
        if cleanup_errors and hasattr(primary, "add_note"):
            primary.add_note("workspace no-sync fixture cleanup was incomplete")
        raise primary
    if cleanup_errors:
        raise AcceptanceError("workspace no-sync fixture cleanup could not be verified")


def verify_workspace_immediate_no_sync(workspace: pathlib.Path, *, owner_uid: int,
                                       owner_gid: int) -> None:
    """Run the shared no-sync probe through the singleton guest SSH route."""
    workspace_immediate_no_sync_probe(
        workspace, owner_uid=owner_uid, owner_gid=owner_gid)


def _host_metrics_check() -> None:
    _guest_ssh(host_metrics_contract_command(), operation="verify_host_metrics_transport")


def _guest_ssh(command: str, *, timeout: int = 30,
               operation: str = "run fixed guest SSH check") -> None:
    key = pathlib.Path("/etc/little-mester-vm/control_ed25519").read_bytes()
    known = pathlib.Path("/etc/little-mester-vm/known_hosts").read_bytes()
    runtime = pathlib.Path(f"/run/user/{os.getuid()}")
    info = os.lstat(runtime)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise AcceptanceError("private owner runtime directory is unavailable or unsafe")
    with tempfile.TemporaryDirectory(prefix="lm-system-accept-", dir=runtime) as directory:
        key_path, hosts_path = pathlib.Path(directory) / "identity", pathlib.Path(directory) / "known_hosts"
        key_path.write_bytes(key)
        key_path.chmod(0o600)
        hosts_path.write_bytes(known)
        hosts_path.chmod(0o600)
        run(["/usr/bin/ssh", "-F", "/dev/null", "-p", "22222", "-i", str(key_path),
             "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
             "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={hosts_path}",
             "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ProxyCommand=none", "-o", "ProxyJump=none",
             "-o", "ConnectTimeout=5", "-o", "ClearAllForwardings=yes",
             "mester@127.0.0.1", f"/bin/bash -lc {shlex.quote(command)}"],
            timeout=timeout, operation=operation)


def _tui_check(root: pathlib.Path) -> None:
    try:
        _TUI_ACCEPTANCE.qualify_tui(
            [str(root / "lab-vm"), "system", "tui"],
            {**os.environ, "TERM": "xterm-256color", "LM_VM_TERM_VALIDATED": "1"})
    except _TUI_ACCEPTANCE.TuiAcceptanceError as error:
        raise AcceptanceError(str(error)) from error


def _lifecycle_preflight(root: pathlib.Path) -> None:
    """Resolve owner-side dependencies and protected credentials before starting QEMU."""
    try:
        import pexpect  # noqa: F401
    except ImportError as error:
        raise AcceptanceError("python3-pexpect is required for OpenCode TUI acceptance") from error
    for tool in ("/usr/bin/ssh", "/usr/bin/ss", "/usr/bin/stat"):
        if not os.path.isfile(tool) or not os.access(tool, os.X_OK):
            raise AcceptanceError(f"fixed owner acceptance dependency is unavailable: {pathlib.Path(tool).name}")
    runtime = pathlib.Path(f"/run/user/{os.getuid()}")
    info = os.lstat(runtime)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise AcceptanceError("private owner runtime directory is unavailable or unsafe")
    control_gid = grp.getgrnam("lm-vm-control").gr_gid
    if control_gid not in os.getgroups() and control_gid != os.getegid():
        raise AcceptanceError("invoking process lacks effective lm-vm-control group membership")
    for path, gid, mode in ((pathlib.Path("/etc/little-mester-vm/control_ed25519"), control_gid, 0o640),
                            (pathlib.Path("/etc/little-mester-vm/known_hosts"), 0, 0o644)):
        info = os.lstat(path)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != gid
                or stat.S_IMODE(info.st_mode) != mode or info.st_nlink != 1):
            raise AcceptanceError(f"fixed SSH credential asset is not safely deployed: {path.name}")


def _proxy_policy_checks(proxy_path: pathlib.Path | None = None) -> None:
    path = (pathlib.Path("/usr/lib/little-mester-vm/proxy.py")
            if proxy_path is None else pathlib.Path(proxy_path))
    try:
        info = os.lstat(path)
    except OSError as error:
        raise AcceptanceError("deployed egress policy module is unavailable") from error
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != 0 or info.st_gid != 0
            or stat.S_IMODE(info.st_mode) != 0o644 or info.st_nlink != 1):
        raise AcceptanceError("deployed egress policy module has unsafe metadata")
    spec = importlib.util.spec_from_file_location("installed_vm_proxy_policy", path)
    if spec is None or spec.loader is None:
        raise AcceptanceError("deployed egress policy module is unavailable")
    module = importlib.util.module_from_spec(spec)
    previous = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous
    blocked = module.host_networks()
    for address in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "fc00::1"):
        if module._is_allowed_public_destination(ipaddress.ip_address(address), blocked):
            raise AcceptanceError("egress proxy policy allowed a private or link-local destination")


def _initial_running_state(vm: dict[str, str], proxy: dict[str, str]) -> bool:
    states = {UNIT: vm, PROXY_UNIT: proxy}
    states.update({unit: service_state(unit) for unit in (WORKSPACE_UNIT, METRICS_UNIT)})
    running = []
    for unit, state in states.items():
        active = state.get("ActiveState") == "active"
        pid = int(state.get("MainPID", "0"))
        if ((active and pid <= 1)
                or (state.get("ActiveState") in ("inactive", "failed") and pid != 0)
                or state.get("ActiveState") not in ("active", "inactive", "failed")):
            raise AcceptanceError(f"unit state is ambiguous; preserving it without lifecycle changes: {unit}")
        running.append(active)
    if any(value != running[0] for value in running[1:]):
        raise AcceptanceError("fixed VM service lifecycle state is ambiguous; preserving all units")
    return running[0]


def _restore_initial_state(root: pathlib.Path, was_running: bool, *,
                           timeout: int = 45) -> tuple[dict[str, str], dict[str, str]]:
    operation = "up" if was_running else "down"
    run([str(root / "lab-vm"), "system", operation], timeout=1005 if was_running else 60,
        operation=f"restore_initial_vm_state_{operation}")
    deadline = time.monotonic() + timeout
    previous: tuple[tuple[str | None, str | None, str | None], ...] | None = None
    stable_samples = 0
    states: tuple[dict[str, str], ...] = ()
    while time.monotonic() < deadline:
        remaining = deadline - time.monotonic()
        states = tuple(service_state(unit, timeout=remaining) for unit in SYSTEM_UNITS)
        if was_running:
            restored = all(state.get("ActiveState") == "active"
                           and int(state.get("MainPID", "0")) > 1 for state in states)
        else:
            restored = all(state.get("ActiveState") in ("inactive", "failed")
                           and state.get("MainPID") == "0" for state in states)
        signature = tuple((state.get("ActiveState"), state.get("MainPID"), state.get("Result"))
                          for state in states)
        if restored and signature == previous:
            stable_samples += 1
            if stable_samples >= 2:
                return states[0], states[1]
        else:
            stable_samples = 0
        previous = signature
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(0.1, remaining))
    raise AcceptanceError(
        f"initial lifecycle state did not settle within {timeout}s "
        f"(initially_running={was_running}): {states}")


def _require_normal_stop(timeout: int = 30) -> None:
    """Wait for both systemd stop jobs to finish, rejecting failures and live PIDs."""
    deadline = time.monotonic() + timeout
    states: dict[str, dict[str, str]] = {}
    while True:
        states = {}
        pending = False
        for unit in SYSTEM_UNITS:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AcceptanceError(f"unit shutdown did not complete within {timeout}s: {states}")
            state = service_state(unit, timeout=remaining)
            states[unit] = state
            active = state.get("ActiveState")
            raw_pid = state.get("MainPID")
            if raw_pid is None:
                raise AcceptanceError(f"systemd omitted MainPID during normal shutdown: {unit} ({state})")
            pid = int(raw_pid)
            if active == "failed":
                raise AcceptanceError(f"unit entered failed state during normal shutdown: {unit} ({state})")
            if active == "inactive":
                if pid != 0:
                    raise AcceptanceError(f"inactive unit has an unexpected live MainPID: {unit} ({state})")
                if state.get("Result") != "success":
                    raise AcceptanceError(f"unit did not stop cleanly: {unit} ({state})")
                continue
            if active == "deactivating":
                # A live MainPID is expected only while systemd completes this stop job.
                if pid < 0 or pid == 1:
                    raise AcceptanceError(f"deactivating unit has an unexpected MainPID: {unit} ({state})")
                pending = True
                continue
            raise AcceptanceError(f"unit was not stopped and is not completing shutdown: {unit} ({state})")
        if not pending:
            return
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise AcceptanceError(f"unit shutdown did not complete within {timeout}s: {states}")
        time.sleep(min(0.1, remaining))


def accept(root: pathlib.Path, progress=None) -> int:
    timer = StageTimer()
    initial_vm, initial_proxy = verify(root, progress=progress, require_workspace=True)
    vm_running = _initial_running_state(initial_vm, initial_proxy)
    sys.dont_write_bytecode = True
    _lifecycle_preflight(root)
    workspace_policy = _load_workspace_policy(root)
    workspace_assignment = _optional_workspace_assignment(
        workspace_policy, uid=os.getuid(), required=True)
    if workspace_assignment is None:
        raise AcceptanceError("owner acceptance requires its verified workspace assignment")
    _proxy_policy_checks()
    before_disk = disk_identity()
    _mark(progress, "preflight", initial_vm_running=vm_running,
          initial_vm_state=initial_vm, initial_proxy_state=initial_proxy,
          disk_identity={"device": before_disk[0], "inode": before_disk[1]})
    _mark(progress, "proxy_private_target_policy")
    print("system_vm_gate=proxy_private_target_policy:PASS")
    marker = f".lm-system-accept-{uuid.uuid4().hex}"
    expected = f"systemd-owner-acceptance-{uuid.uuid4().hex}"
    _mark(progress, "lifecycle_started", lifecycle_started=True,
          restoration_outcome="PENDING")
    stage = "guest_readiness_ssh"
    operation = "start_initial_vm"
    try:
        with timer.timed_stage(Stage.INITIAL_VM_START_READINESS):
            run([str(root / "lab-vm"), "system", "up"], timeout=1005,
                operation=operation, capture=False, stream=True, reporter=timer,
                stage=Stage.INITIAL_VM_START_READINESS, progress_interval=15,
                progress=_lifecycle_progress(SYSTEM_UNITS))
            operation = "wait_for_initial_guest_readiness"
            first = _wait_active(UNIT, operation=operation)
            _verify_workspace_daemon_privileges()
        _mark(progress, "guest_readiness_ssh")
        print("system_vm_gate=guest_readiness_ssh:PASS")
        stage = "network_boundaries"
        operation = "verify_duplicate_start_is_idempotent"
        run([str(root / "lab-vm"), "system", "up"], timeout=60, operation=operation)
        duplicate = service_state(UNIT)
        if duplicate.get("MainPID") != first.get("MainPID"):
            raise AcceptanceError("duplicate start replaced the active QEMU MainPID")
        operation = "verify_initial_network_boundaries"
        with timer.timed_stage(Stage.NETWORK_BOUNDARIES):
            _network_checks(first)
        _mark(progress, "network_boundaries")
        print("system_vm_gate=network_boundaries:PASS")
        stage = "host_metrics_transport"
        operation = "verify_host_metrics_transport"
        with timer.timed_stage(Stage.HOST_METRICS_TRANSPORT):
            _host_metrics_check()
        _mark(progress, "host_metrics_transport")
        print("system_vm_gate=host_metrics_transport:PASS source=host")
        stage = "workspace_immediate_coherence"
        operation = "verify_workspace_write_close_without_sync"
        with timer.timed_stage(Stage.WORKSPACE_IMMEDIATE_COHERENCE):
            verify_workspace_immediate_no_sync(
                workspace_assignment.path, owner_uid=workspace_assignment.uid,
                owner_gid=pwd.getpwuid(workspace_assignment.uid).pw_gid)
        _mark(progress, "workspace_immediate_coherence")
        print("system_vm_gate=workspace_immediate_coherence:PASS sync_before_observation=not_requested")
        stage = "persistence_fixture"
        operation = "create_and_verify_persistence_marker"
        with timer.timed_stage(Stage.PERSISTENCE_FIXTURE):
            _guest_ssh(_guest_persistence_marker_command("create", marker, expected),
                       operation=operation)
        stage = "direct_egress_blocked"
        operation = "verify_direct_egress_is_blocked"
        with timer.timed_stage(Stage.DIRECT_EGRESS_BLOCKED):
            _guest_ssh(direct_egress_blocked_command(),
                       operation=operation)
        _mark(progress, "direct_egress_blocked")
        print("system_vm_gate=direct_egress_blocked:PASS")
        stage = "opencode_tui"
        operation = "exercise_opencode_tui"
        with timer.timed_stage(Stage.OPENCODE_TUI):
            _tui_check(root)
        _mark(progress, "opencode_tui")
        print("system_vm_gate=opencode_tui:PASS")
        stage = "same_disk_persistence"
        with timer.timed_stage(Stage.CLEAN_VM_SHUTDOWN):
            operation = "stop_vm_cleanly_before_restart"
            run([str(root / "lab-vm"), "system", "down"], timeout=60, operation=operation)
            operation = "verify_clean_vm_shutdown"
            _require_normal_stop()
            operation = "verify_disk_identity_after_shutdown"
            if disk_identity() != before_disk:
                raise AcceptanceError("fixed disk identity changed during shutdown")
        with timer.timed_stage(Stage.SAME_DISK_RESTART_READINESS):
            operation = "restart_vm_on_same_disk"
            run([str(root / "lab-vm"), "system", "up"], timeout=1005,
                operation=operation, capture=False, stream=True, reporter=timer,
                stage=Stage.SAME_DISK_RESTART_READINESS, progress_interval=15,
                progress=_lifecycle_progress(SYSTEM_UNITS))
            operation = "wait_for_restarted_guest_readiness"
            restarted = _wait_active(UNIT, operation=operation)
            operation = "verify_disk_identity_after_restart"
            if disk_identity() != before_disk:
                raise AcceptanceError("fixed disk identity changed across restart")
            operation = "verify_persistence_marker_after_restart"
            _guest_ssh(_guest_persistence_marker_command("verify", marker, expected),
                       operation=operation)
            operation = "remove_persistence_marker"
            _guest_ssh(_guest_persistence_marker_command("remove", marker, expected),
                       operation=operation)
            operation = "verify_restarted_network_boundaries"
            with timer.timed_stage(Stage.NETWORK_BOUNDARIES):
                _network_checks(restarted)
        _mark(progress, "same_disk_persistence")
        _mark(progress, "final_vm_state", final_vm_state=restarted,
              final_proxy_state=service_state(PROXY_UNIT),
              final_workspace_state=service_state(WORKSPACE_UNIT),
              final_metrics_state=service_state(METRICS_UNIT),
              disk_identity={"device": before_disk[0], "inode": before_disk[1]},
              restoration_outcome="NOT_REQUIRED_SUCCESS_VM_LEFT_RUNNING")
        print("system_vm_gate=same_disk_persistence:PASS")
        print("system_vm_gate=final_vm_state:PASS")
        print(f"system_vm_accept=PASS disk_device={before_disk[0]} disk_inode={before_disk[1]} final=RUNNING")
        print("system_vm_result=PASS")
        return 0
    except BaseException as failure:
        print("system_vm_result=FAIL")
        if isinstance(failure, AcceptanceError):
            reason = str(failure)
        elif isinstance(failure, OSError):
            reason = f"{type(failure).__name__}: {failure.strerror or 'operation failed'}"
        elif isinstance(failure, subprocess.TimeoutExpired):
            reason = f"command timed out after {failure.timeout}s; captured output omitted"
        else:
            reason = "exception detail omitted to avoid recording guest or terminal output"
        diagnostic = {
            "stage": stage,
            "operation": operation,
            "exception_type": type(failure).__name__,
            "cause_type": type(failure.__cause__).__name__ if failure.__cause__ else None,
            "reason": reason[:1600],
        }
        try:
            _mark(progress, "failure_diagnostic", failure_diagnostic=diagnostic)
        except BaseException:
            # Diagnostic persistence must never prevent lifecycle restoration.
            pass
        # Restore the initial lifecycle state on failure, including an already-running owner VM.
        try:
            restored = _restore_initial_state(root, vm_running)
        except BaseException as restore_error:
            observed = {}
            for unit in SYSTEM_UNITS:
                try:
                    observed[unit] = service_state(unit)
                except BaseException:
                    observed[unit] = {"ActiveState": "UNAVAILABLE", "MainPID": "UNAVAILABLE"}
            restore_reason = (str(restore_error) if isinstance(restore_error, AcceptanceError)
                              else f"{type(restore_error).__name__}; details omitted for safety")
            try:
                _mark(progress, "restoration", restoration_outcome="FAIL",
                      restoration_error=type(restore_error).__name__,
                      restoration_reason=restore_reason[:1600],
                      restoration_observed_state=observed)
            except BaseException:
                pass
            raise AcceptanceError(
                f"{stage}/{operation} failed ({type(failure).__name__}: {reason}); "
                f"initial running={vm_running} state could not be restored "
                f"({restore_reason[:500]})") from restore_error
        try:
            _mark(progress, "restoration", restoration_outcome="PASS",
                  restored_vm_state=restored[0], restored_proxy_state=restored[1])
        except BaseException:
            # State restoration succeeded; a report write failure cannot undo it.
            pass
        if isinstance(failure, (KeyboardInterrupt, SystemExit)):
            raise
        raise AcceptanceError(
            f"{stage}/{operation} failed ({type(failure).__name__}: {reason})") from failure


def _profile_target_identity(target: dict) -> tuple:
    """Return the immutable selected-profile context carried by the fixed helper."""
    required = {"schema_version", "name", "owner_uid", "runtime", "units", "services",
                "ports", "metrics_socket", "metrics_user", "disk", "workspace"}
    if (not isinstance(target, dict) or set(target) != required
            or type(target.get("schema_version")) is not int
            or target["schema_version"] != 1):
        raise AcceptanceError("fixed profile verification returned an unsupported target schema")
    name = target.get("name")
    runtime = target.get("runtime")
    if (not isinstance(name, str) or re.fullmatch(r"[a-z][a-z0-9-]{0,31}", name) is None
            or type(target.get("owner_uid")) is not int or target["owner_uid"] <= 0
            or not isinstance(runtime, dict)
            or set(runtime) != {"sha", "manifest_sha256"}
            or re.fullmatch(r"[0-9a-f]{40}", runtime.get("sha", "")) is None
            or re.fullmatch(r"[0-9a-f]{64}", runtime.get("manifest_sha256", "")) is None):
        raise AcceptanceError("fixed profile verification returned an invalid profile/runtime identity")
    roles = ("vm", "proxy", "workspace", "metrics")
    units = target.get("units")
    services = target.get("services")
    ports = target.get("ports")
    disk = target.get("disk")
    workspace = target.get("workspace")
    if (not isinstance(units, dict) or set(units) != set(roles)
            or not isinstance(services, dict) or set(services) != set(roles)
            or not isinstance(ports, dict) or set(ports) != {"ssh", "proxy", "metrics"}
            or not isinstance(disk, dict) or set(disk) != {"device", "inode"}):
        raise AcceptanceError("fixed profile verification returned incomplete lifecycle context")
    vm = units["vm"]
    match = re.fullmatch(r"(little-mester-vm-profile-[0-9a-f]{12})\.service", vm) \
        if isinstance(vm, str) else None
    if match is None or units != {
            "vm": match.group(1) + ".service",
            "proxy": match.group(1) + "-proxy.service",
            "workspace": match.group(1) + "-workspace.service",
            "metrics": match.group(1) + "-metrics.service"}:
        raise AcceptanceError("fixed profile verification returned mismatched systemd units")
    if (any(type(ports.get(key)) is not int for key in ports)
            or ports["proxy"] != ports["ssh"] + 1
            or ports["metrics"] != ports["ssh"] + 2
            or not 22223 <= ports["ssh"] <= 23220
            or (ports["ssh"] - 22223) % 3):
        raise AcceptanceError("fixed profile verification returned invalid reserved ports")
    if (any(type(disk.get(key)) is not int or disk[key] <= 0 for key in disk)
            or target["metrics_socket"] != (
                f"/run/little-mester-vm-profiles/{name}/vm/metrics.sock")
            or not isinstance(target.get("metrics_user"), str)
            or re.fullmatch(r"lmv-[0-9a-f]{12}", target["metrics_user"]) is None):
        raise AcceptanceError("fixed profile verification returned invalid runtime paths")
    if workspace is not None:
        if (not isinstance(workspace, dict)
                or set(workspace) != {"path", "device", "inode", "mount_id",
                                      "owner_uid", "owner_gid"}
                or not isinstance(workspace.get("path"), str)
                or not pathlib.PurePosixPath(workspace["path"]).is_absolute()
                or any(type(workspace.get(key)) is not int or workspace[key] <= 0
                       for key in ("device", "inode", "mount_id", "owner_uid", "owner_gid"))
                or workspace["owner_uid"] != target["owner_uid"]):
            raise AcceptanceError("fixed profile verification returned invalid workspace identity")
    for role in roles:
        service = services[role]
        if (not isinstance(service, dict) or service.get("LoadState") != "loaded"
                or service.get("ActiveState") not in ("active", "inactive")
                or not isinstance(service.get("MainPID"), str)
                or not service["MainPID"].isdigit()):
            raise AcceptanceError("fixed profile verification returned invalid unit state")
    return (name, target["owner_uid"], runtime["sha"], runtime["manifest_sha256"],
            tuple(sorted(units.items())), tuple(sorted(ports.items())),
            target["metrics_socket"], target["metrics_user"],
            tuple(sorted(disk.items())),
            None if workspace is None else tuple(sorted(workspace.items())))


def _profile_running(target: dict) -> bool:
    states = [target["services"][role]["ActiveState"]
              for role in ("vm", "proxy", "workspace", "metrics")]
    if all(state == "active" for state in states):
        return True
    if all(state == "inactive" for state in states):
        return False
    raise ProfileStateUnavailable(
        "profile services are not in one stable all-active or all-inactive state")


def accept_profile(target: dict, *, verify_target, lifecycle, guest_exec,
                   tui_argv: list[str], tui_env: dict[str, str], progress=None) -> dict:
    """Run shared owner qualification primitives against one installed profile.

    The fixed root helper supplies the target identity. Lifecycle and guest
    commands are callbacks to the public profile interface; TUI qualification
    uses the shared bounded PTY implementation. No checkout lifecycle code runs
    as root, and this routine never changes the profile's pinned runtime.
    """
    initial_identity = _profile_target_identity(target)
    if target["workspace"] is None:
        raise AcceptanceError("profile acceptance requires a verified workspace assignment")
    if (not isinstance(tui_argv, list) or not tui_argv
            or not isinstance(tui_env, dict)
            or any(not isinstance(key, str) or not isinstance(value, str)
                   or "\0" in key or "\0" in value for key, value in tui_env.items())):
        raise AcceptanceError("profile acceptance has no public TUI route")
    initial = verify_target()
    if _profile_target_identity(initial) != initial_identity:
        raise AcceptanceError("profile identity changed before acceptance began")
    initially_running = _profile_running(initial)
    workspace = initial["workspace"]
    before_disk = dict(initial["disk"])
    marker = ".lm-system-accept-" + uuid.uuid4().hex
    expected = "profile-owner-acceptance-" + uuid.uuid4().hex
    marker_maybe_created = False
    stage = "preflight"
    operation = "verify_selected_profile"

    def current_target() -> dict:
        observed = verify_target()
        if _profile_target_identity(observed) != initial_identity:
            raise AcceptanceError("selected profile identity changed during acceptance")
        return observed

    def require_running() -> dict:
        observed = current_target()
        if not _profile_running(observed):
            raise AcceptanceError("selected profile did not reach its fully active service state")
        if observed["disk"] != before_disk:
            raise AcceptanceError("selected profile disk identity changed during acceptance")
        return observed

    def execute(command: str, *, timeout: int, label: str) -> None:
        result = guest_exec(command, timeout=timeout, operation=label)
        if type(result) is int and result != 0:
            raise AcceptanceError(f"profile guest operation failed: {label} (exit={result})")

    def network_checks(observed: dict) -> None:
        services = observed["services"]
        state_by_unit = {observed["units"][role]: services[role]
                         for role in ("vm", "proxy", "workspace", "metrics")}
        _network_checks(
            services["vm"], ssh_port=observed["ports"]["ssh"],
            proxy_port=observed["ports"]["proxy"],
            metrics_port=observed["ports"]["metrics"],
            metrics_socket=observed["metrics_socket"],
            metrics_user=observed["metrics_user"],
            metrics_unit=observed["units"]["metrics"],
            proxy_unit=observed["units"]["proxy"],
            state_reader=lambda unit: state_by_unit[unit])

    def restore_initial_state() -> str:
        def settle_after_state_refusal() -> tuple[dict | None, bool]:
            # The fixed verifier intentionally rejects failed/transitional units.
            # Public down has its own bounded unit-graph and terminal-state checks;
            # use it only for that explicit refusal, never for identity/integrity
            # errors, then re-verify the selected target where possible.
            lifecycle("down")
            try:
                observed = current_target()
                _profile_running(observed)
                return observed, False
            except ProfileStateUnavailable:
                # Public down proved a terminal stopped state (inactive or failed,
                # with no MainPID). Keep that proof when failed units remain failed.
                return None, True

        try:
            observed = current_target()
            running = _profile_running(observed)
            stopped_by_public_down = False
        except ProfileStateUnavailable:
            observed, stopped_by_public_down = settle_after_state_refusal()
            running = False if stopped_by_public_down else _profile_running(observed)
        marker_cleanup_error = None
        if marker_maybe_created:
            try:
                if not running:
                    lifecycle("up")
                    observed = require_running()
                    running = True
                    stopped_by_public_down = False
                execute(_guest_persistence_marker_command("remove-if-present", marker, expected),
                        timeout=30, label="remove_persistence_marker_after_failure")
            except BaseException as error:
                # The marker may not have been created if its create request failed.
                # Do not skip lifecycle restoration if its guarded cleanup fails.
                marker_cleanup_error = error
        try:
            observed = current_target()
            running = _profile_running(observed)
            stopped_by_public_down = False
        except ProfileStateUnavailable:
            observed, stopped_by_public_down = settle_after_state_refusal()
            running = False
        if initially_running and not running:
            lifecycle("up")
            observed = require_running()
            running = True
            stopped_by_public_down = False
        elif not initially_running and not stopped_by_public_down and running:
            lifecycle("down")
            try:
                observed = current_target()
                running = _profile_running(observed)
                stopped_by_public_down = False
            except ProfileStateUnavailable:
                observed = None
                running = False
                stopped_by_public_down = True
        if initially_running:
            restored = current_target()
            if not _profile_running(restored):
                raise AcceptanceError("profile acceptance could not restore the initial running state")
        elif not stopped_by_public_down:
            restored = current_target()
            if _profile_running(restored):
                raise AcceptanceError("profile acceptance could not restore the initial stopped state")
        if marker_cleanup_error is not None:
            raise AcceptanceError(
                "profile lifecycle was restored but persistence marker cleanup could not be verified") \
                from marker_cleanup_error
        return "RUNNING" if initially_running else "STOPPED"

    try:
        _mark(progress, "profile_verification", runtime_sha=initial["runtime"]["sha"],
              disk_identity=before_disk,
              workspace_identity={key: workspace[key] for key in (
                  "device", "inode", "mount_id", "owner_uid", "owner_gid")})
        _mark(progress, "preflight", initial_state=("RUNNING" if initially_running else "STOPPED"))
        stage, operation = "preflight", "verify_selected_runtime_proxy_policy"
        _proxy_policy_checks(pathlib.Path(__file__).with_name("proxy.py"))
        _mark(progress, "proxy_private_target_policy")
        stage, operation = "guest_readiness_ssh", "verify_public_profile_guest_exec"
        if not initially_running:
            operation = "start_selected_profile"
            lifecycle("up")
        observed = require_running()
        execute("true", timeout=30, label="verify_strict_host_key_pinned_ssh")
        _mark(progress, "guest_readiness_ssh")

        stage, operation = "network_boundaries", "verify_profile_network_restrictions"
        network_checks(observed)
        _mark(progress, "network_boundaries")

        stage, operation = "host_metrics_transport", "verify_guest_host_metrics_contract"
        execute(host_metrics_contract_command(), timeout=30,
                label="verify_guest_host_metrics_contract")
        _mark(progress, "host_metrics_transport")

        stage, operation = "workspace_immediate_coherence", "verify_workspace_write_close_without_sync"
        def workspace_exec(_context, command, *, operation):
            execute(command, timeout=30, label=operation)
        workspace_immediate_no_sync_probe(
            pathlib.Path(workspace["path"]), owner_uid=workspace["owner_uid"],
            owner_gid=workspace["owner_gid"], guest_exec=workspace_exec)
        _mark(progress, "workspace_immediate_coherence")

        stage, operation = "persistence_fixture", "create_guest_persistence_marker"
        marker_maybe_created = True
        execute(_guest_persistence_marker_command("create", marker, expected),
                timeout=30, label=operation)
        _mark(progress, "persistence_fixture")

        stage, operation = "direct_egress_blocked", "verify_direct_guest_egress_is_blocked"
        execute(direct_egress_blocked_command(), timeout=30, label=operation)
        _mark(progress, "direct_egress_blocked")

        stage, operation = "opencode_tui", "qualify_public_profile_tui"
        try:
            _TUI_ACCEPTANCE.qualify_tui(
                tui_argv, tui_env)
        except _TUI_ACCEPTANCE.TuiAcceptanceError as error:
            raise AcceptanceError(str(error)) from error
        _mark(progress, "opencode_tui", model_calls=0)

        stage, operation = "same_disk_persistence", "stop_profile_for_same_disk_restart"
        lifecycle("down")
        stopped = current_target()
        if _profile_running(stopped) or stopped["disk"] != before_disk:
            raise AcceptanceError("profile did not stop on the same persistent disk identity")
        operation = "restart_profile_on_same_disk"
        lifecycle("up")
        restarted = require_running()
        operation = "verify_persistence_marker_after_restart"
        execute(_guest_persistence_marker_command("verify", marker, expected),
                timeout=30, label=operation)
        operation = "remove_persistence_marker"
        execute(_guest_persistence_marker_command("remove", marker, expected),
                timeout=30, label=operation)
        marker_maybe_created = False
        network_checks(restarted)
        _mark(progress, "same_disk_persistence", disk_identity=before_disk)
        _mark(progress, "final_profile_state", final_state="RUNNING",
              runtime_sha=initial["runtime"]["sha"], disk_identity=before_disk,
              restoration_outcome="NOT_REQUIRED_SUCCESS_PROFILE_LEFT_RUNNING")
        print(f"profile_accept=PASS name={initial['name']} "
              f"runtime_sha={initial['runtime']['sha']} final=RUNNING")
        return {"profile": initial["name"], "runtime_sha": initial["runtime"]["sha"],
                "disk_identity": before_disk, "final_state": "RUNNING"}
    except BaseException as failure:
        if isinstance(failure, AcceptanceError):
            reason = str(failure)
        elif isinstance(failure, subprocess.TimeoutExpired):
            reason = f"command timed out after {failure.timeout}s; captured output omitted"
        elif isinstance(failure, OSError):
            reason = f"{type(failure).__name__}: {failure.strerror or 'operation failed'}"
        else:
            reason = "exception detail omitted to avoid recording guest or terminal output"
        try:
            _mark(progress, "failure_diagnostic", failure_diagnostic={
                "stage": stage, "operation": operation,
                "exception_type": type(failure).__name__, "reason": reason[:1600]})
        except BaseException:
            pass
        try:
            restored = restore_initial_state()
        except BaseException as restore_error:
            try:
                _mark(progress, "restoration", restoration_outcome="FAIL",
                      restoration_error=type(restore_error).__name__)
            except BaseException:
                pass
            raise AcceptanceError(
                f"{stage}/{operation} failed ({type(failure).__name__}: {reason}); "
                f"initial profile state could not be restored ({type(restore_error).__name__})") \
                from restore_error
        try:
            _mark(progress, "restoration", restoration_outcome="PASS",
                  restored_profile_state=restored)
        except BaseException:
            pass
        if isinstance(failure, (KeyboardInterrupt, SystemExit)):
            raise
        raise AcceptanceError(
            f"{stage}/{operation} failed ({type(failure).__name__}: {reason})") from failure

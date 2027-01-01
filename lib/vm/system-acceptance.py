#!/usr/bin/env python3
"""Shared named-profile owner qualification and guest/workspace probes."""

from __future__ import annotations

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
import time
import uuid

CONFIG = pathlib.Path("/etc/little-mester-vm")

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
    """A selected profile has failed or transitional service state."""

class WorkspaceNoSyncCoherenceError(AcceptanceError):
    """A completed no-sync fixture did not retain the expected bytes."""

class WorkspaceNoSyncSecurityError(AcceptanceError):
    """A no-sync fixture violated its fixed type, identity, or confinement."""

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
        operation: str = "profile acceptance command", stream: bool = False,
        reporter=None, stage: Stage | None = None, progress_interval: float = 0,
        progress=None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    try:
        result = _STAGE_REPORTING.run_process(
            argv, timeout=timeout, capture=capture, stream=stream,
            output_limit=256 * 1024, reporter=reporter, stage=stage,
            operation=operation, progress_interval=progress_interval,
            progress=progress,
            env=({**os.environ, "LC_ALL": "C"} if env is None else env))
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


def _mark(progress, name: str, **evidence) -> None:
    if progress is not None:
        progress(name, **evidence)

def _network_checks(vm: dict[str, str], *, ssh_port: int, proxy_port: int,
                    metrics_port: int, metrics_socket: str, metrics_user: str,
                    metrics_unit: str, proxy_unit: str, state_reader) -> None:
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

def _metrics_socket_check(path: str, *, reserved_port: int,
                          service_user: str, service_unit: str,
                          state_reader) -> None:
    """Require successful profile socket readiness without crossing its DAC boundary.

    The private metrics unit's ExecStartPost validates the socket type, owner,
    group, mode, link count, and live Unix connection as the profile identity
    (or through the fixed profile-control helper). An unprivileged owner/CI caller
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

def workspace_immediate_no_sync_probe(workspace: pathlib.Path, *, owner_uid: int,
                                      owner_gid: int, guest_exec,
                                      guest_context: object = None) -> None:
    """Prove both write/close/new-open directions using an explicit guest executor."""
    if not callable(guest_exec):
        raise ValueError("workspace no-sync probe requires an explicit guest executor")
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

def _proxy_policy_checks(proxy_path: pathlib.Path) -> None:
    path = pathlib.Path(proxy_path)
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

def _profile_target_identity(target: dict) -> tuple:
    """Return the immutable selected-profile context carried by profile-control."""
    required = {"schema_version", "name", "owner_uid", "runtime", "units", "services",
                "ports", "metrics_socket", "metrics_user", "disk", "workspace"}
    if (not isinstance(target, dict) or set(target) != required
            or type(target.get("schema_version")) is not int
            or target["schema_version"] != 1):
        raise AcceptanceError("profile-control returned an unsupported target schema")
    name = target.get("name")
    runtime = target.get("runtime")
    if (not isinstance(name, str) or re.fullmatch(r"[a-z][a-z0-9-]{0,31}", name) is None
            or type(target.get("owner_uid")) is not int or target["owner_uid"] <= 0
            or not isinstance(runtime, dict)
            or set(runtime) != {"sha", "manifest_sha256"}
            or re.fullmatch(r"[0-9a-f]{40}", runtime.get("sha", "")) is None
            or re.fullmatch(r"[0-9a-f]{64}", runtime.get("manifest_sha256", "")) is None):
        raise AcceptanceError("profile-control returned an invalid profile/runtime identity")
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
        raise AcceptanceError("profile-control returned incomplete lifecycle context")
    vm = units["vm"]
    match = re.fullmatch(r"(little-mester-vm-profile-[0-9a-f]{12})\.service", vm) \
        if isinstance(vm, str) else None
    if match is None or units != {
            "vm": match.group(1) + ".service",
            "proxy": match.group(1) + "-proxy.service",
            "workspace": match.group(1) + "-workspace.service",
            "metrics": match.group(1) + "-metrics.service"}:
        raise AcceptanceError("profile-control returned mismatched systemd units")
    if (any(type(ports.get(key)) is not int for key in ports)
            or ports["proxy"] != ports["ssh"] + 1
            or ports["metrics"] != ports["ssh"] + 2
            or not 22223 <= ports["ssh"] <= 23220
            or (ports["ssh"] - 22223) % 3):
        raise AcceptanceError("profile-control returned invalid reserved ports")
    if (any(type(disk.get(key)) is not int or disk[key] <= 0 for key in disk)
            or target["metrics_socket"] != (
                f"/run/little-mester-vm-profiles/{name}/vm/metrics.sock")
            or not isinstance(target.get("metrics_user"), str)
            or re.fullmatch(r"lmv-[0-9a-f]{12}", target["metrics_user"]) is None):
        raise AcceptanceError("profile-control returned invalid runtime paths")
    if workspace is not None:
        if (type(workspace) is dict and workspace == {"kind": "guest-local"}):
            pass
        elif (not isinstance(workspace, dict)
              or set(workspace) != {"path", "device", "inode", "mount_id",
                                    "owner_uid", "owner_gid"}
              or not isinstance(workspace.get("path"), str)
              or not pathlib.PurePosixPath(workspace["path"]).is_absolute()
              or any(type(workspace.get(key)) is not int or workspace[key] <= 0
                     for key in ("device", "inode", "mount_id", "owner_uid", "owner_gid"))
              or workspace["owner_uid"] != target["owner_uid"]):
            raise AcceptanceError("profile-control returned invalid workspace identity")
    for role in roles:
        service = services[role]
        if (not isinstance(service, dict) or service.get("LoadState") != "loaded"
                or service.get("ActiveState") not in ("active", "inactive")
                or not isinstance(service.get("MainPID"), str)
                or not service["MainPID"].isdigit()):
            raise AcceptanceError("profile-control returned invalid unit state")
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

    The signed root helper supplies the target identity. Lifecycle and guest
    commands are callbacks to the public profile interface; TUI qualification
    uses the shared bounded PTY implementation. No checkout lifecycle code runs
    as root, and this routine never changes the profile's pinned runtime.
    """
    initial_identity = _profile_target_identity(target)
    if (target["workspace"] is None
            or target["workspace"] == {"kind": "guest-local"}):
        raise AcceptanceError("profile acceptance requires a verified host workspace assignment")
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
            # The selected-profile verifier intentionally rejects failed/transitional units.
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

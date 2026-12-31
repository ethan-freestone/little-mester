#!/usr/bin/env python3
"""Validated identities and derived paths for the fixed VM and named profiles."""

from __future__ import annotations

import dataclasses
import errno
import hashlib
import json
import math
import os
import pathlib
import pwd
import re
import select
import socket
import stat
import struct
import subprocess
import time


PROFILE_NAME = re.compile(r"[a-z][a-z0-9-]{0,31}\Z")
COMMIT_SHA = re.compile(r"[0-9a-f]{40,64}\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
RESERVED_NAMES = frozenset({
    "system", "profiles", "installations", "prune", "bootstrap", "control",
    "prepare-dependencies",
})
PROFILE_PORT_FIRST = 22223
PROFILE_PORT_LAST_START = 23220


class InvalidInstance(ValueError):
    """A protected instance record cannot safely describe a VM instance."""


class SystemdGraphAbsent(InvalidInstance):
    """An active-only stop found a complete absent graph before side effects."""

    def __init__(self, states: dict[str, dict[str, str]]):
        super().__init__("VM shutdown graph is completely absent")
        self.states = states


def _socket_metadata(info, *, uid: int, gid: int,
                     modes: tuple[int, ...] = (0o600, 0o700)):
    """Validate one captured private QMP socket stat result without following links."""
    mode = stat.S_IMODE(info.st_mode)
    kind = ("socket" if stat.S_ISSOCK(info.st_mode) else
            "symlink" if stat.S_ISLNK(info.st_mode) else
            "directory" if stat.S_ISDIR(info.st_mode) else
            "regular" if stat.S_ISREG(info.st_mode) else "other")
    evidence = (f"type={kind} uid={info.st_uid} gid={info.st_gid} "
                f"mode={mode:04o} nlink={info.st_nlink}")
    if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != uid or info.st_gid != gid
            or mode not in modes or info.st_nlink != 1):
        raise InvalidInstance("QMP socket metadata is unsafe; " + evidence)
    return info


def validate_qmp_socket(path: pathlib.Path, *, uid: int, gid: int,
                        modes: tuple[int, ...] = (0o600, 0o700)):
    """Validate the exact type, service identity, private mode, and link count."""
    try:
        info = path.lstat()
    except OSError as error:
        raise InvalidInstance("QMP socket metadata is unavailable") from error
    return _socket_metadata(info, uid=uid, gid=gid, modes=modes)


def validate_qmp_socket_stat(info, *, uid: int, gid: int,
                             modes: tuple[int, ...] = (0o600, 0o700)):
    """Validate an already captured lstat result for race-safe cleanup checks."""
    return _socket_metadata(info, uid=uid, gid=gid, modes=modes)


def _check_qmp_pidfd(pidfd: int) -> None:
    poller = select.poll()
    poller.register(pidfd, select.POLLIN | select.POLLHUP | select.POLLERR)
    if poller.poll(0):
        raise InvalidInstance("QEMU MainPID exited during identity-bound QMP operation")


def _recv_qmp_line(client: socket.socket, deadline: float, buffer: bytearray) -> dict:
    while b"\n" not in buffer:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise InvalidInstance("QMP exchange exceeded its bounded deadline")
        client.settimeout(remaining)
        chunk = client.recv(min(4096, 65536 - len(buffer)))
        if not chunk:
            raise InvalidInstance("QMP peer closed before completing its response")
        buffer.extend(chunk)
        if len(buffer) > 65536:
            raise InvalidInstance("QMP response exceeded its fixed size bound")
    line, _, remainder = buffer.partition(b"\n")
    buffer[:] = remainder
    try:
        value = json.loads(line)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise InvalidInstance("QMP peer returned malformed JSON") from error
    if not isinstance(value, dict):
        raise InvalidInstance("QMP peer returned an invalid message")
    return value


def _open_qmp_peer(pid: int, *, qmp_runtime: pathlib.Path,
                   qmp_socket_path: pathlib.Path, service_uid: int,
                   service_gid: int, deadline: float, pidfd: int):
    _check_qmp_pidfd(pidfd)
    try:
        runtime_info = qmp_runtime.lstat()
    except OSError as error:
        raise InvalidInstance("private QMP RuntimeDirectory is unavailable") from error
    if (not stat.S_ISDIR(runtime_info.st_mode) or stat.S_ISLNK(runtime_info.st_mode)
            or runtime_info.st_uid != service_uid
            or stat.S_IMODE(runtime_info.st_mode) != 0o700):
        raise InvalidInstance("QMP RuntimeDirectory must be private to the dedicated VM service identity")
    if qmp_socket_path != qmp_runtime / "qmp.sock":
        raise InvalidInstance("QMP socket is outside its fixed private runtime directory")
    validate_qmp_socket(qmp_socket_path, uid=service_uid, gid=service_gid)
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        client.settimeout(min(2.0, max(0.1, deadline - time.monotonic())))
        client.connect(str(qmp_socket_path))
        peer = struct.unpack("3i", client.getsockopt(socket.SOL_SOCKET,
                                                      socket.SO_PEERCRED, 12))
        if peer[0] != pid or peer[1] != service_uid:
            raise InvalidInstance("QMP peer differs from the exact QEMU PID and service identity")
        _check_qmp_pidfd(pidfd)
        buffer = bytearray()
        if not isinstance(_recv_qmp_line(client, deadline, buffer).get("QMP"), dict):
            raise InvalidInstance("QMP peer did not send its protocol greeting")
        client.settimeout(max(0.1, deadline - time.monotonic()))
        client.sendall((json.dumps({"execute": "qmp_capabilities"}, separators=(",", ":"))
                        + "\r\n").encode())
        while True:
            response = _recv_qmp_line(client, deadline, buffer)
            if "event" in response:
                continue
            if "error" in response or not isinstance(response.get("return"), dict):
                raise InvalidInstance("QMP rejected its fixed capability negotiation")
            break
        return client, buffer
    except (OSError, TimeoutError) as error:
        client.close()
        raise InvalidInstance("identity-bound QMP connection could not be completed") from error
    except BaseException:
        client.close()
        raise


def qmp_powerdown_and_wait(pid: int, *, timeout_seconds: float,
                           qmp_runtime: pathlib.Path, qmp_socket_path: pathlib.Path,
                           service_uid: int, service_gid: int | None = None) -> None:
    """Power down only the exact service-owned QEMU process at its private QMP peer."""
    if type(pid) is not int or pid <= 1 or not 0 < timeout_seconds <= 20:
        raise InvalidInstance("invalid fixed QMP stop request")
    qmp_runtime = pathlib.Path(qmp_runtime)
    qmp_socket_path = pathlib.Path(qmp_socket_path)
    if service_gid is None:
        try:
            service_gid = pwd.getpwuid(service_uid).pw_gid
        except KeyError as error:
            raise InvalidInstance("QMP service group is unavailable") from error
    try:
        pidfd = os.pidfd_open(pid, 0)
    except OSError as error:
        if error.errno == errno.ESRCH:
            return
        raise InvalidInstance("could not bind shutdown to the systemd MainPID") from error
    deadline = time.monotonic() + timeout_seconds
    client = None
    try:
        client, buffer = _open_qmp_peer(
            pid, qmp_runtime=qmp_runtime, qmp_socket_path=qmp_socket_path,
            service_uid=service_uid, service_gid=service_gid,
            deadline=deadline, pidfd=pidfd)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise InvalidInstance("QMP exchange exceeded its bounded deadline")
        client.settimeout(remaining)
        client.sendall((json.dumps({"execute": "system_powerdown"}, separators=(",", ":"))
                        + "\r\n").encode())
        while True:
            response = _recv_qmp_line(client, deadline, buffer)
            if "event" in response:
                continue
            if "error" in response or not isinstance(response.get("return"), dict):
                raise InvalidInstance("QMP rejected fixed graceful-shutdown command")
            break
        poller = select.poll()
        poller.register(pidfd, select.POLLIN | select.POLLHUP | select.POLLERR)
        remaining_ms = max(0, int((deadline - time.monotonic()) * 1000))
        if not poller.poll(remaining_ms):
            raise InvalidInstance(
                "QEMU did not exit after bounded QMP system_powerdown; "
                "systemd KILL fallback required")
    except (OSError, TimeoutError) as error:
        raise InvalidInstance("could not complete identity-bound bounded QMP shutdown") from error
    finally:
        if client is not None:
            client.close()
        os.close(pidfd)


def qmp_query_status(pid: int, *, qmp_runtime: pathlib.Path,
                     qmp_socket_path: pathlib.Path, service_uid: int,
                     service_gid: int | None = None,
                     timeout_seconds: float = 2.0) -> dict[str, bool | str]:
    """Return only the allowlisted status fields from an identity-pinned QMP peer."""
    if type(pid) is not int or pid <= 1 or not 0 < timeout_seconds <= 5:
        raise InvalidInstance("invalid bounded QMP observation request")
    qmp_runtime = pathlib.Path(qmp_runtime)
    qmp_socket_path = pathlib.Path(qmp_socket_path)
    if service_gid is None:
        try:
            service_gid = pwd.getpwuid(service_uid).pw_gid
        except KeyError as error:
            raise InvalidInstance("QMP service group is unavailable") from error
    deadline = time.monotonic() + timeout_seconds
    try:
        pidfd = os.pidfd_open(pid, 0)
    except OSError as error:
        raise InvalidInstance("could not bind QMP observation to the exact QEMU PID") from error
    try:
        client, buffer = _open_qmp_peer(
            pid, qmp_runtime=qmp_runtime, qmp_socket_path=qmp_socket_path,
            service_uid=service_uid, service_gid=service_gid,
            deadline=deadline, pidfd=pidfd)
    except BaseException:
        os.close(pidfd)
        raise
    try:
        client.settimeout(max(0.1, deadline - time.monotonic()))
        client.sendall((json.dumps({"execute": "query-status"}, separators=(",", ":"))
                        + "\r\n").encode())
        while True:
            response = _recv_qmp_line(client, deadline, buffer)
            if "event" in response:
                continue
            result = response.get("return")
            if "error" in response or not isinstance(result, dict):
                raise InvalidInstance("QMP status observation was rejected")
            status = result.get("status")
            running = result.get("running")
            single_step = result.get("singlestep")
            if (not isinstance(status, str)
                    or not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", status)
                    or type(running) is not bool or type(single_step) is not bool):
                raise InvalidInstance("QMP status observation has an invalid fixed schema")
            return {"status": status, "running": running, "singlestep": single_step}
    finally:
        client.close()
        os.close(pidfd)


@dataclasses.dataclass(frozen=True)
class Instance:
    """Small runtime descriptor; all privileged paths are fixed or derived."""

    kind: str
    name: str
    owner_uid: int | None
    runtime_sha: str | None
    vm_uid: int | None
    vm_gid: int | None
    proxy_uid: int | None
    proxy_gid: int | None
    cpus: int
    memory_mib: int
    ssh_port: int
    proxy_port: int
    metrics_port: int
    state_root: pathlib.Path
    config_root: pathlib.Path
    vm_state: pathlib.Path
    client_state: pathlib.Path
    qmp_runtime: pathlib.Path
    proxy_runtime: pathlib.Path
    workspace_runtime: pathlib.Path
    disk: pathlib.Path
    seed: pathlib.Path
    control_key: pathlib.Path
    host_key: pathlib.Path
    known_hosts: pathlib.Path
    base_path: pathlib.Path | None
    vm_user: str
    proxy_user: str
    vm_unit: str
    proxy_unit: str
    workspace_unit: str
    metrics_unit: str
    workspace_path: pathlib.Path | None
    # Live validation observations only. Durable profile assignments are
    # carried by the protected mapping and never inferred from these values.
    workspace_device: int | None
    workspace_inode: int | None
    workspace_mount_id: int | None
    workspace_uid: int | None = None
    workspace_gid: int | None = None
    workspace_mode: str = "host-assigned"

    @property
    def workspace_user(self) -> str:
        if self.kind == "singleton":
            return "lm-vm-workspace"
        return "lmw-" + self.vm_user.removeprefix("lmv-")

    @property
    def qmp_socket(self) -> pathlib.Path:
        return self.qmp_runtime / "qmp.sock"

    @property
    def proxy_port_file(self) -> pathlib.Path:
        return self.proxy_runtime / "port"

    @property
    def metrics_socket(self) -> pathlib.Path:
        if self.kind == "singleton":
            return pathlib.Path("/run/little-mester-vm-metrics/metrics.sock")
        return self.qmp_runtime / "metrics.sock"

    @property
    def workspace_socket(self) -> pathlib.Path:
        return self.workspace_runtime / "virtiofs.sock"

    @property
    def workspace_share(self) -> pathlib.Path:
        return self.workspace_runtime / "share"

    @property
    def workspace_assignment_runtime(self) -> pathlib.Path:
        return self.workspace_runtime / "assignment.json"

    @property
    def workspace_dropin(self) -> pathlib.Path:
        return pathlib.Path("/etc/systemd/system") / f"{self.workspace_unit}.d" / "20-workspace.conf"

    @classmethod
    def singleton(cls) -> "Instance":
        """The existing fixed system VM identity, paths, resources and ports."""
        state = pathlib.Path("/var/lib/little-mester-vm")
        config = pathlib.Path("/etc/little-mester-vm")
        qmp = pathlib.Path("/run/little-mester-vm")
        proxy = pathlib.Path("/run/lm-vm-proxy")
        workspace = pathlib.Path("/run/little-mester-vm-workspace")
        return cls(
            kind="singleton", name="little-mester-system-vm", owner_uid=None,
            runtime_sha=None, vm_uid=None, vm_gid=None, proxy_uid=None, proxy_gid=None,
            cpus=2, memory_mib=4096, ssh_port=22222, proxy_port=32128, metrics_port=32129,
            state_root=state, config_root=config, vm_state=state, client_state=config,
            qmp_runtime=qmp, proxy_runtime=proxy, workspace_runtime=workspace,
            disk=state / "disk.qcow2", seed=state / "seed.iso",
            control_key=config / "control_ed25519", host_key=config / "ssh_host_ed25519_key",
            known_hosts=config / "known_hosts", base_path=None,
            vm_user="lm-vm", proxy_user="lm-vm-proxy",
            vm_unit="little-mester-vm.service",
            proxy_unit="little-mester-vm-proxy.service",
            workspace_unit="little-mester-vm-workspace.service",
            metrics_unit="little-mester-vm-metrics.service", workspace_path=None,
            workspace_device=None, workspace_inode=None, workspace_mount_id=None)

    @classmethod
    def profile(cls, *, name: str, owner_uid: int, runtime_sha: str,
                vm_uid: int, vm_gid: int, proxy_uid: int, proxy_gid: int,
                base_source_sha256: str, base_manifest_sha256: str, ssh_port: int,
                cpus: int = 2, memory_mib: int = 4096,
                 workspace_path: str | None = None, workspace_device: int | None = None,
                  workspace_inode: int | None = None,
                  workspace_mount_id: int | None = None,
                  workspace_uid: int = 3, workspace_gid: int = 3,
                  workspace_mode: str = "host-assigned") -> "Instance":
        """Validate mapping values and derive every privileged path/name locally.

        The caller must first read and validate the protected mapping. Neither a
        mapping nor a public CLI request can choose a filesystem path, unit,
        service name, QEMU option, or account name.
        """
        if (not isinstance(name, str) or not PROFILE_NAME.fullmatch(name)
                or name in RESERVED_NAMES):
            raise InvalidInstance("profile name is outside the allowed grammar")
        for label, value in (("owner UID", owner_uid), ("VM UID", vm_uid),
                             ("VM GID", vm_gid), ("proxy UID", proxy_uid),
                             ("proxy GID", proxy_gid)):
            if type(value) is not int:
                raise InvalidInstance(f"profile {label} must be an integer")
        if (not 1 <= owner_uid < 2**32 - 1
                or not 1 <= vm_uid < 1000 or not 1 <= proxy_uid < 1000):
            raise InvalidInstance("profile owner/service UID is outside its allowed range")
        if not 1 <= vm_gid < 1000 or not 1 <= proxy_gid < 1000:
            raise InvalidInstance("profile service GID is outside its allowed range")
        if vm_uid == proxy_uid or vm_gid == proxy_gid:
            raise InvalidInstance("profile VM and proxy identities must be distinct")
        if (workspace_uid is None) != (workspace_gid is None):
            raise InvalidInstance("profile workspace identity must be complete or absent")
        if workspace_uid is not None and (
                type(workspace_uid) is not int or not 1 <= workspace_uid < 1000
                or type(workspace_gid) is not int or not 1 <= workspace_gid < 1000
                or workspace_uid in (vm_uid, proxy_uid, owner_uid)
                or workspace_gid in (vm_gid, proxy_gid)):
            raise InvalidInstance("profile workspace identity must be private and distinct")
        if not isinstance(runtime_sha, str) or not COMMIT_SHA.fullmatch(runtime_sha):
            raise InvalidInstance("profile runtime pin must be a complete lowercase commit SHA")
        if (not isinstance(base_source_sha256, str)
                or not SHA256.fullmatch(base_source_sha256)
                or not isinstance(base_manifest_sha256, str)
                or not SHA256.fullmatch(base_manifest_sha256)):
            raise InvalidInstance("profile approved-base identity is malformed")
        if type(cpus) is not int or not 1 <= cpus <= 16:
            raise InvalidInstance("profile CPU allocation is outside its fixed safe range")
        if type(memory_mib) is not int or not 256 <= memory_mib <= 65536:
            raise InvalidInstance("profile memory allocation is outside its fixed safe range")
        if (type(ssh_port) is not int or not PROFILE_PORT_FIRST <= ssh_port <= PROFILE_PORT_LAST_START
                or (ssh_port - PROFILE_PORT_FIRST) % 3 != 0):
            raise InvalidInstance("profile SSH port is not an available start of a reserved port block")
        if workspace_path is not None and (
                not isinstance(workspace_path, str) or not workspace_path.startswith("/")
                or any(character in workspace_path for character in "\0\n\r")):
            raise InvalidInstance("profile workspace observation must be an absolute safe path")
        if workspace_mode not in ("host-assigned", "guest-local"):
            raise InvalidInstance("profile workspace mode is unsupported")
        if workspace_mode == "guest-local" and workspace_path is not None:
            raise InvalidInstance("guest-local profile cannot contain a host workspace path")
        workspace_identity = (workspace_device, workspace_inode, workspace_mount_id)
        if workspace_path is None:
            if any(value is not None for value in workspace_identity):
                raise InvalidInstance("profile workspace identity has no assigned path")
        elif not (all(value is None for value in workspace_identity)
                  or all(type(value) is int and value > 0 for value in workspace_identity)):
            raise InvalidInstance("profile workspace identity is incomplete")

        identity = hashlib.sha256(f"{owner_uid}:{name}".encode("ascii")).hexdigest()[:12]
        state = pathlib.Path("/var/lib/little-mester-vm/profiles") / name
        config = pathlib.Path("/etc/little-mester-vm/profiles") / name
        runtime = pathlib.Path("/run/little-mester-vm-profiles") / name
        vm_state = state / "vm"
        client_state = state / "client"
        vm_unit = f"little-mester-vm-profile-{identity}.service"
        return cls(
            kind="profile", name=name, owner_uid=owner_uid, runtime_sha=runtime_sha,
            vm_uid=vm_uid, vm_gid=vm_gid, proxy_uid=proxy_uid, proxy_gid=proxy_gid,
            cpus=cpus, memory_mib=memory_mib, ssh_port=ssh_port,
            proxy_port=ssh_port + 1, metrics_port=ssh_port + 2,
            state_root=state, config_root=config, vm_state=vm_state,
            client_state=client_state, qmp_runtime=runtime / "vm",
            proxy_runtime=runtime / "proxy", workspace_runtime=runtime / "workspace",
            disk=vm_state / "disk.qcow2", seed=vm_state / "seed.iso",
            control_key=client_state / "control_ed25519",
            host_key=vm_state / "ssh_host_ed25519_key",
            known_hosts=client_state / "known_hosts",
            base_path=(pathlib.Path("/var/lib/little-mester-vm/bases")
                       / base_source_sha256 / "base.qcow2"),
            vm_user=f"lmv-{identity}", proxy_user=f"lmp-{identity}",
            vm_unit=vm_unit,
            proxy_unit=vm_unit.removesuffix(".service") + "-proxy.service",
            workspace_unit=vm_unit.removesuffix(".service") + "-workspace.service",
            metrics_unit=vm_unit.removesuffix(".service") + "-metrics.service",
            workspace_path=None if workspace_path is None else pathlib.Path(workspace_path),
            workspace_device=workspace_device, workspace_inode=workspace_inode,
            workspace_mount_id=workspace_mount_id,
            workspace_uid=workspace_uid, workspace_gid=workspace_gid,
            workspace_mode=workspace_mode)


SYSTEMD_SINGLETON_UNITS = (
    "little-mester-vm.service",
    "little-mester-vm-proxy.service",
    "little-mester-vm-workspace.service",
    "little-mester-vm-metrics.service",
)
SYSTEMD_PROFILE_ROLES = ("vm", "proxy", "workspace", "metrics")


def systemd_unit_names(instance: object) -> tuple[str, ...]:
    """Return the canonical closed service graph for a validated descriptor.

    Profile descriptors can originate in another import of this file (the
    signed control helper deliberately loads its bundled policy by path), so
    accept the frozen dataclass shape across those module instances. The
    service graph itself is still re-derived from the profile's validated
    owner/name identity; callers cannot supply an arbitrary unit tuple.
    """
    if not dataclasses.is_dataclass(instance) or isinstance(instance, type):
        raise InvalidInstance("systemd shutdown requires a validated VM instance")
    try:
        kind = instance.kind
        name = instance.name
        owner_uid = instance.owner_uid
        observed = tuple(getattr(instance, f"{role}_unit")
                         for role in SYSTEMD_PROFILE_ROLES)
    except (AttributeError, TypeError) as error:
        raise InvalidInstance("systemd shutdown instance is incomplete") from error

    if kind == "singleton":
        if (name != "little-mester-system-vm" or owner_uid is not None
                or observed != SYSTEMD_SINGLETON_UNITS):
            raise InvalidInstance("systemd shutdown singleton graph is not canonical")
        return SYSTEMD_SINGLETON_UNITS

    if (kind != "profile" or type(name) is not str
            or PROFILE_NAME.fullmatch(name) is None or name in RESERVED_NAMES
            or type(owner_uid) is not int or not 1 <= owner_uid < 2**32 - 1):
        raise InvalidInstance("systemd shutdown profile identity is invalid")
    identity = hashlib.sha256(f"{owner_uid}:{name}".encode("ascii")).hexdigest()[:12]
    prefix = f"little-mester-vm-profile-{identity}"
    expected = (
        prefix + ".service",
        prefix + "-proxy.service",
        prefix + "-workspace.service",
        prefix + "-metrics.service",
    )
    if observed != expected:
        raise InvalidInstance("systemd shutdown profile graph is not its derived identity")
    return expected


def _stop_deadline_remaining(deadline: float, *, action: str) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise InvalidInstance(f"{action} exceeded the fixed shutdown deadline")
    return remaining


def _systemd_unit_shutdown_state(unit: str, *, deadline: float) -> dict[str, str]:
    remaining = _stop_deadline_remaining(
        deadline, action=f"systemd state query for {unit}")
    result = subprocess.run(
        ["/usr/bin/systemctl", "show", "--no-pager", "--property=LoadState",
         "--property=ActiveState", "--property=MainPID", "--property=ControlGroup", unit],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True, timeout=min(10, remaining), check=False)
    _stop_deadline_remaining(deadline, action=f"systemd state query for {unit}")
    if result.returncode:
        raise InvalidInstance(f"could not verify VM service state: {unit}")
    values: dict[str, str] = {}
    for line in result.stdout.splitlines():
        key, separator, value = line.partition("=")
        if not separator or key in values:
            raise InvalidInstance(f"systemd returned malformed VM service state: {unit}")
        values[key] = value
    if set(values) != {"LoadState", "ActiveState", "MainPID", "ControlGroup"}:
        raise InvalidInstance(f"systemd returned incomplete VM service state: {unit}")
    return values


def _require_no_systemd_unit_jobs(units: tuple[str, ...], *, deadline: float) -> None:
    remaining = _stop_deadline_remaining(deadline, action="pending systemd job proof")
    result = subprocess.run(
        ["/usr/bin/systemctl", "list-jobs", "--no-legend", "--no-pager"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True, timeout=min(10, remaining), check=False)
    _stop_deadline_remaining(deadline, action="pending systemd job proof")
    if result.returncode:
        raise InvalidInstance("could not verify VM service jobs before shutdown")
    if any(any(unit in line.split() for unit in units)
           for line in result.stdout.splitlines()):
        raise InvalidInstance("VM shutdown is blocked by a pending systemd job")


@dataclasses.dataclass(frozen=True)
class ActiveStopResult:
    """Status, deadline-checked state proof, and shared stop deadline."""

    returncode: int
    states: dict[str, dict[str, str]]
    deadline: float


def _stop_instance_services(
        instance: object, *, privileged: bool, timeout: float,
        allow_confirmed_absence: bool, deadline: float | None = None,
        before_stop=None,
) -> tuple[int, dict[str, dict[str, str]], float]:
    """Run under the caller's existing lock; this policy acquires no locks."""
    units = systemd_unit_names(instance)
    if (type(privileged) is not bool or type(timeout) not in (int, float)
            or not math.isfinite(timeout) or not 0 < timeout <= 120):
        raise InvalidInstance("systemd shutdown bounds are invalid")
    if deadline is None:
        deadline = time.monotonic() + timeout
    elif (type(deadline) not in (int, float) or not math.isfinite(deadline)):
        raise InvalidInstance("systemd shutdown deadline is invalid")
    if before_stop is not None and not callable(before_stop):
        raise InvalidInstance("systemd shutdown pre-stop check is invalid")
    _stop_deadline_remaining(deadline, action="systemd shutdown preflight")

    initial = {
        unit: _systemd_unit_shutdown_state(unit, deadline=deadline) for unit in units
    }
    absent = [
        state["LoadState"] == "not-found"
        and state["ActiveState"] == "inactive"
        and state["MainPID"] == "0"
        and state["ControlGroup"] == ""
        for state in initial.values()
    ]
    if all(absent):
        if not allow_confirmed_absence:
            raise SystemdGraphAbsent(initial)
        _require_no_systemd_unit_jobs(units, deadline=deadline)
        repeated = {
            unit: _systemd_unit_shutdown_state(unit, deadline=deadline) for unit in units
        }
        if not all(state["LoadState"] == "not-found"
                   and state["ActiveState"] == "inactive"
                   and state["MainPID"] == "0"
                   and state["ControlGroup"] == ""
                   for state in repeated.values()):
            raise InvalidInstance("VM service appeared during confirmed-absence shutdown")
        _require_no_systemd_unit_jobs(units, deadline=deadline)
        return 0, repeated, deadline
    if any(absent):
        raise InvalidInstance("VM shutdown found a partial or changing unit graph")

    for unit, state in initial.items():
        if (state["LoadState"] != "loaded"
                or state["ActiveState"] not in (
                    "active", "activating", "deactivating", "reloading", "inactive", "failed")
                or re.fullmatch(r"(?:0|[1-9][0-9]*)", state["MainPID"]) is None):
            raise InvalidInstance(
                f"VM service state is unsafe or ambiguous before shutdown: {unit}")
    _require_no_systemd_unit_jobs(units, deadline=deadline)
    if before_stop is not None:
        before_stop()
        _stop_deadline_remaining(deadline, action="systemd pre-stop configuration proof")
        _require_no_systemd_unit_jobs(units, deadline=deadline)
    remaining = _stop_deadline_remaining(deadline, action="systemd stop transaction")
    prefix = ["/usr/bin/sudo", "-n"] if privileged else []
    try:
        result = subprocess.run(
            [*prefix, "/usr/bin/systemctl", "stop", *units],
            stdin=subprocess.DEVNULL, timeout=remaining, check=False)
    except subprocess.TimeoutExpired as error:
        raise InvalidInstance("systemd did not complete the full VM stop transaction") from error

    observed = {
        unit: _systemd_unit_shutdown_state(unit, deadline=deadline) for unit in units
    }
    load_states = {state["LoadState"] for state in observed.values()}
    if load_states == {"not-found"}:
        if not all(state["ActiveState"] == "inactive"
                   and state["MainPID"] == "0" and state["ControlGroup"] == ""
                   for state in observed.values()):
            raise InvalidInstance(
                "systemd stop transaction produced an ambiguous absent unit graph")
        _require_no_systemd_unit_jobs(units, deadline=deadline)
        repeated = {
            unit: _systemd_unit_shutdown_state(unit, deadline=deadline) for unit in units
        }
        if not all(state["LoadState"] == "not-found"
                   and state["ActiveState"] == "inactive"
                   and state["MainPID"] == "0" and state["ControlGroup"] == ""
                   for state in repeated.values()):
            raise InvalidInstance("VM service graph changed after complete absence")
        _require_no_systemd_unit_jobs(units, deadline=deadline)
        return result.returncode, repeated, deadline
    if load_states != {"loaded"}:
        raise InvalidInstance("systemd stop transaction left a mixed or ambiguous unit graph")

    stopped: dict[str, dict[str, str]] = {}
    for unit, state in observed.items():
        if (state["LoadState"] != "loaded"
                or state["ActiveState"] not in ("inactive", "failed")
                or state["MainPID"] != "0"):
            raise InvalidInstance(
                f"systemd stop transaction did not stop all VM services: {unit}")
        stopped[unit] = state
    return result.returncode, stopped, deadline


def stop_instance_services(instance: object, *, privileged: bool = False,
                           timeout: float = 60,
                           deadline: float | None = None) -> int:
    """Idempotently stop a canonical fixed or profile service graph."""
    returncode, _states, _deadline = _stop_instance_services(
        instance, privileged=privileged, timeout=timeout,
        allow_confirmed_absence=True, deadline=deadline)
    return returncode


def stop_active_instance_services(instance: object, *, timeout: float = 60,
                                  deadline: float | None = None,
                                  before_stop=None) -> ActiveStopResult:
    """Stop only a completely loaded profile graph after caller-specific preflight."""
    returncode, states, deadline = _stop_instance_services(
        instance, privileged=False, timeout=timeout,
        allow_confirmed_absence=False, deadline=deadline, before_stop=before_stop)
    return ActiveStopResult(returncode, states, deadline)

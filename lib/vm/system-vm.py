#!/usr/bin/env python3
"""Fixed systemd-owned VM runtime and owner command implementation.

The privileged fixed-service launcher holds a shared update lock, drops to the
unit's fixed identity, and execs the candidate-built service command. QEMU
therefore remains systemd's MainPID while the lock lives for the service
lifetime. No operation accepts a unit, path, QEMU option, or remote command
from its caller.
"""

from __future__ import annotations

import argparse
import ctypes
import errno
import fcntl
import grp
import importlib.util
import hashlib
import json
import os
import pathlib
import pwd
import re
import secrets
import select
import selectors
import shlex
import shutil
import socket
import stat
import struct
import signal
import subprocess
import sys
import time


# The fixed singleton executes this file directly under systemd.  Set this
# before loading adjacent helpers; -I alone still allows bytecode-cache writes.
if __name__ == "__main__":
    sys.dont_write_bytecode = True


INSTANCE_POLICY_PATH = pathlib.Path(__file__).with_name("vm-instance.py")
INSTANCE_POLICY_SPEC = importlib.util.spec_from_file_location(
    "system_vm_instance_policy", INSTANCE_POLICY_PATH)
if INSTANCE_POLICY_SPEC is None or INSTANCE_POLICY_SPEC.loader is None:
    raise RuntimeError("fixed VM instance descriptor is unavailable")
INSTANCE_POLICY = importlib.util.module_from_spec(INSTANCE_POLICY_SPEC)
sys.modules[INSTANCE_POLICY_SPEC.name] = INSTANCE_POLICY
INSTANCE_POLICY_SPEC.loader.exec_module(INSTANCE_POLICY)
INSTANCE = INSTANCE_POLICY.Instance.singleton()
CLOUD_INIT_STATUS_SPEC = importlib.util.spec_from_file_location(
    "system_vm_cloud_init_status", pathlib.Path(__file__).with_name("cloud-init-status.py"))
if CLOUD_INIT_STATUS_SPEC is None or CLOUD_INIT_STATUS_SPEC.loader is None:
    raise RuntimeError("shared cloud-init status policy is unavailable")
CLOUD_INIT_STATUS_POLICY = importlib.util.module_from_spec(CLOUD_INIT_STATUS_SPEC)
CLOUD_INIT_STATUS_SPEC.loader.exec_module(CLOUD_INIT_STATUS_POLICY)
STAGE_REPORTING_SPEC = importlib.util.spec_from_file_location(
    "system_vm_stage_reporting", pathlib.Path(__file__).with_name("vm-stage-reporting.py"))
if STAGE_REPORTING_SPEC is None or STAGE_REPORTING_SPEC.loader is None:
    raise RuntimeError("shared VM stage reporter is unavailable")
STAGE_REPORTING = importlib.util.module_from_spec(STAGE_REPORTING_SPEC)
STAGE_REPORTING_SPEC.loader.exec_module(STAGE_REPORTING)
StageTimer = STAGE_REPORTING.StageTimer
Stage = STAGE_REPORTING.Stage
CODE_LOCK_SPEC = importlib.util.spec_from_file_location(
    "system_vm_code_lock", pathlib.Path(__file__).with_name("vm-code-lock.py"))
if CODE_LOCK_SPEC is None or CODE_LOCK_SPEC.loader is None:
    raise RuntimeError("shared VM code-lock policy is unavailable")
CODE_LOCK_POLICY = importlib.util.module_from_spec(CODE_LOCK_SPEC)
sys.modules[CODE_LOCK_SPEC.name] = CODE_LOCK_POLICY
CODE_LOCK_SPEC.loader.exec_module(CODE_LOCK_POLICY)

SERVICE_USER = INSTANCE.vm_user
PROXY_USER = INSTANCE.proxy_user
SYSTEM_UNITS = ("little-mester-vm.service", "little-mester-vm-proxy.service",
               "little-mester-vm-workspace.service", "little-mester-vm-metrics.service")
CONTROL_GROUP = "lm-vm-control"
KVM_GROUP = "kvm"
STATE_DIRECTORY_MODE = 0o751
PR_SET_NO_NEW_PRIVS = 38
NNP_REQUIRED_ROLES = frozenset({"qemu", "proxy", "metrics"})
STATE = INSTANCE.state_root
CONFIG = INSTANCE.config_root
DISK = INSTANCE.disk
SEED = INSTANCE.seed
CONTROL_KEY = INSTANCE.control_key
HOST_KEY = INSTANCE.host_key
KNOWN_HOSTS = INSTANCE.known_hosts
QMP_RUNTIME = INSTANCE.qmp_runtime
QMP_SOCKET_PATH = INSTANCE.qmp_socket
PROXY_RUNTIME = INSTANCE.proxy_runtime
PROXY_PORT_FILE = INSTANCE.proxy_port_file
SSH_PORT = INSTANCE.ssh_port
PROXY_PORT = INSTANCE.proxy_port
WORKSPACE_SOCKET = INSTANCE.workspace_socket
QMP_STOP_TIMEOUT = 18.0
SSH_READY_TIMEOUT = 900.0
GUEST_COMMAND_ARGUMENT_LIMIT = 64
GUEST_COMMAND_BYTES_LIMIT = 4 * 1024
GUEST_COMMAND_SHELL_BYTES_LIMIT = 24 * 1024
GUEST_COMMAND_TIMEOUT_MAX = 3600
# GNU timeout's TERM/KILL grace can expire without killing descendants when
# the direct command exits on TERM. Use its group-wide KILL at the deadline;
# the abrupt remote status is preserved rather than inferred from SSH 255.
GUEST_COMMAND_REMOTE_TIMEOUT_SIGNAL = "KILL"
GUEST_COMMAND_TRANSPORT_GRACE_SECONDS = 8
GUEST_COMMAND_CANCELLATION_SIGNALS = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)
GUEST_TIMEOUT_BINARY = "/usr/bin/timeout"
IMAGE_SHA256 = "28e6cfe70a195c262710462f8047639f7948b48adcb4a3f1417fe1a53850ab6d"
IMAGE_URL = "https://cloud-images.ubuntu.com/releases/resolute/release-20261129/ubuntu-26.04-server-cloudimg-amd64.img"
IMAGE_NAME = "base-image.part"
DISK_PART = "disk.qcow2.part"
CODE_UPDATE_LOCK = CONFIG / "code-update.lock"
CODE_UPDATE_MARKER = CONFIG / "code-update.in-progress"
GUEST_COMPAT_MAX_OUTPUT = CLOUD_INIT_STATUS_POLICY.MAX_STATUS_OUTPUT
CLOUD_INIT_STATUS_COMMAND = "cloud-init status --format=json"
GUEST_PROVISIONED_COMMAND = (
    "test -f /var/lib/mester-v3-provisioned && "
    "test ! -L /var/lib/mester-v3-provisioned")


class Refused(RuntimeError):
    pass


class GuestSSHTimeout(Refused):
    """A bounded captured guest command timed out; callers may retry by policy."""

    def __init__(self, message: str, *, stderr: bytes = b""):
        super().__init__(message)
        self.stderr = stderr


class _GuestCommandCancelled(BaseException):
    def __init__(self, signum: int):
        self.signum = signum


def _require_fixed_file(path: pathlib.Path, *, uid: int, mode: int,
                        regular: bool = True, group: str | None = None) -> os.stat_result:
    try:
        info = os.lstat(path)
    except OSError as error:
        raise Refused(f"fixed VM asset is unavailable: {path.name}") from error
    if (stat.S_ISLNK(info.st_mode) or (regular and not stat.S_ISREG(info.st_mode))
            or info.st_uid != uid or stat.S_IMODE(info.st_mode) != mode
            or info.st_nlink != 1):
        raise Refused(f"fixed VM asset has unsafe type, owner, mode, or link count: {path.name}")
    if group is not None:
        try:
            gid = grp.getgrnam(group).gr_gid
        except KeyError as error:
            raise Refused("fixed VM control group is unavailable") from error
        if info.st_gid != gid or (gid not in os.getgroups() and gid != os.getegid()):
            raise Refused("fixed VM asset is not readable through the exact control group")
    return info


def _validate_code_lock_fd(fd: int) -> None:
    try:
        CODE_LOCK_POLICY._validate_code_lock_fd(fd)
    except CODE_LOCK_POLICY.Refused as error:
        raise Refused(str(error)) from error


def take_code_lock(*, exclusive: bool = False) -> int:
    """Open and retain the protected lifecycle lock for a service or profile."""
    try:
        return CODE_LOCK_POLICY.take_code_lock(exclusive=exclusive)
    except CODE_LOCK_POLICY.Refused as error:
        raise Refused(str(error)) from error


def _verify_kvm_access() -> None:
    try:
        kvm_gid = grp.getgrnam(KVM_GROUP).gr_gid
        info = os.stat("/dev/kvm", follow_symlinks=False)
    except (KeyError, OSError) as error:
        raise Refused("KVM device or exact kvm group is unavailable") from error
    if (not stat.S_ISCHR(info.st_mode) or info.st_gid != kvm_gid
            or stat.S_IMODE(info.st_mode) & 0o060 != 0o060
            or kvm_gid not in os.getgroups()):
        raise Refused("/dev/kvm must be group-owned by kvm and accessible through the service's exact supplementary group")
    if not os.access("/dev/kvm", os.R_OK | os.W_OK, effective_ids=True):
        raise Refused("service identity lacks DAC read/write access to /dev/kvm")


def _set_no_new_privs() -> None:
    """Make the post-drop service exec non-escalating despite systemd's '+' prefix."""
    libc = ctypes.CDLL(None, use_errno=True)
    prctl = libc.prctl
    prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong,
                      ctypes.c_ulong, ctypes.c_ulong]
    prctl.restype = ctypes.c_int
    if prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        error = ctypes.get_errno()
        detail = os.strerror(error) if error else "unknown prctl error"
        raise Refused(f"could not set no_new_privs for locked service: {detail}")


def _locked_service_exec(kind: str, owner: str | None = None) -> None:
    """Take a root-opened shared lock, drop to a fixed unit identity, then exec."""
    if os.geteuid() != 0:
        raise Refused("locked service launcher must be invoked by its fixed systemd unit")
    if kind not in ("qemu", "proxy", "workspace", "metrics"):
        raise Refused("unsupported fixed locked service role")
    if kind == "workspace":
        if not isinstance(owner, str) or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", owner):
            raise Refused("fixed workspace unit owner is invalid")
        service_name = owner
    else:
        if owner is not None:
            raise Refused("unexpected owner for fixed service role")
        service_name = {"qemu": SERVICE_USER, "proxy": PROXY_USER,
                        "metrics": SERVICE_USER}[kind]
    try:
        service = pwd.getpwnam(service_name)
        if service.pw_uid == 0:
            raise Refused("root cannot be a fixed service identity")
        control_gid = grp.getgrnam(CONTROL_GROUP).gr_gid
        kvm_gid = grp.getgrnam(KVM_GROUP).gr_gid if kind == "qemu" else None
    except KeyError as error:
        raise Refused("fixed locked service identity is unavailable") from error
    fd = take_code_lock()
    try:
        if kind == "qemu":
            exec_qemu(INSTANCE, lock_fd=fd)
            return
        if kind == "metrics":
            exec_metrics(INSTANCE, lock_fd=fd)
            return
        if kind == "workspace":
            policy = _workspace_policy()
            try:
                policy.serve_default(lock_fd=fd)
            except policy.Refused as error:
                raise Refused(str(error)) from error
            return
        groups = [control_gid] if kind == "workspace" else []
        os.setgroups(sorted(set(groups)))
        os.setgid(service.pw_gid)
        os.setuid(service.pw_uid)
        if kind in NNP_REQUIRED_ROLES:
            _set_no_new_privs()
        elif kind != "workspace":
            raise Refused("locked service role has no explicit no_new_privs policy")
        if kind == "proxy":
            argv = ["/usr/bin/python3", "-I", str(pathlib.Path(__file__).with_name("proxy.py")),
                    "--port-file", str(PROXY_PORT_FILE), "--port", str(PROXY_PORT)]
        else:
            raise Refused("unsupported fixed locked service role")
        os.set_inheritable(fd, True)
        os.execv(argv[0], argv)
    finally:
        os.close(fd)


def _validate_runtime_directory(path: pathlib.Path = QMP_RUNTIME, *,
                                service_uid: int | None = None) -> None:
    try:
        info = os.lstat(path)
        expected_uid = (pwd.getpwnam(SERVICE_USER).pw_uid
                        if service_uid is None else service_uid)
    except (KeyError, OSError) as error:
        raise Refused("private QMP RuntimeDirectory is unavailable") from error
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != expected_uid or stat.S_IMODE(info.st_mode) != 0o700):
        raise Refused("QMP RuntimeDirectory must be private to the dedicated VM service identity")


def _validate_metrics_socket(path: pathlib.Path, *, service_uid: int,
                             service_gid: int) -> None:
    def evidence(info=None, *, error: OSError | None = None) -> str:
        if info is None:
            if isinstance(error, FileNotFoundError):
                return "type=missing uid=- gid=- mode=- nlink=-"
            number = error.errno if isinstance(error, OSError) else 0
            return f"type=unavailable errno={number} uid=- gid=- mode=- nlink=-"
        kind = ("socket" if stat.S_ISSOCK(info.st_mode) else
                "symlink" if stat.S_ISLNK(info.st_mode) else
                "directory" if stat.S_ISDIR(info.st_mode) else
                "regular" if stat.S_ISREG(info.st_mode) else "other")
        return (f"type={kind} uid={info.st_uid} gid={info.st_gid} "
                f"mode={stat.S_IMODE(info.st_mode):04o} nlink={info.st_nlink}")

    try:
        info = os.lstat(path)
    except OSError as error:
        raise Refused("profile-private metrics socket is unavailable; "
                      + evidence(error=error)) from error
    if (not stat.S_ISSOCK(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != service_uid or info.st_gid != service_gid
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
        raise Refused("profile-private metrics socket identity or permissions are unsafe; "
                      + evidence(info))


def metrics_ready(instance=INSTANCE, *, timeout_seconds: float = 10.0,
                  root_inspection: bool = False) -> None:
    """Gate dependent QEMU startup on a live, private metrics socket."""
    if (type(timeout_seconds) not in (int, float)
            or not 0 < timeout_seconds <= 30):
        raise Refused("metrics readiness deadline is outside its fixed bound")
    if type(root_inspection) is not bool:
        raise Refused("metrics readiness inspection mode is invalid")
    try:
        service = pwd.getpwnam(instance.vm_user)
    except KeyError as error:
        raise Refused("metrics service identity is unavailable") from error
    if root_inspection:
        if (getattr(instance, "kind", None) != "profile" or os.geteuid() != 0):
            raise Refused("root metrics inspection is restricted to the fixed profile readiness helper")
    elif os.geteuid() != service.pw_uid or os.getegid() != service.pw_gid:
        raise Refused("metrics readiness check must run as its service identity")
    deadline = time.monotonic() + timeout_seconds
    last_unavailable = None
    while time.monotonic() < deadline:
        try:
            _validate_metrics_socket(instance.metrics_socket,
                                     service_uid=service.pw_uid,
                                     service_gid=service.pw_gid)
            peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                peer.settimeout(min(1.0, max(0.1, deadline-time.monotonic())))
                peer.connect(str(instance.metrics_socket))
            finally:
                peer.close()
            return
        except OSError as error:
            if error.errno not in (errno.ENOENT, errno.ECONNREFUSED,
                                   errno.EAGAIN, errno.EINTR):
                raise Refused("private host metrics socket failed readiness validation") from error
            time.sleep(0.05)
        except Refused as error:
            if "unavailable" not in str(error):
                raise
            last_unavailable = str(error)
            time.sleep(0.05)
    detail = f"; {last_unavailable}" if last_unavailable else ""
    raise Refused("private host metrics socket did not become ready" + detail)


def _qemu_process_context() -> str:
    """Return a short identity/capability snapshot for asset-open refusals."""
    fields: dict[str, str] = {}
    try:
        with open("/proc/self/status", encoding="ascii") as status:
            for line in status:
                key, separator, value = line.partition(":")
                if separator and key in {
                        "CapEff", "CapPrm", "CapBnd", "CapAmb", "NoNewPrivs"}:
                    fields[key] = value.strip().split()[0]
    except (OSError, UnicodeError):
        pass
    try:
        groups = ",".join(str(group) for group in sorted(set(os.getgroups()))) or "-"
    except OSError:
        groups = "unavailable"
    try:
        mount_namespace = os.readlink("/proc/self/ns/mnt")
    except OSError:
        mount_namespace = "unavailable"
    return (
        f"euid={os.geteuid()} egid={os.getegid()} groups=[{groups}] "
        f"cap_eff={fields.get('CapEff', 'unavailable')} "
        f"cap_prm={fields.get('CapPrm', 'unavailable')} "
        f"cap_bnd={fields.get('CapBnd', 'unavailable')} "
        f"cap_amb={fields.get('CapAmb', 'unavailable')} "
        f"no_new_privs={fields.get('NoNewPrivs', 'unavailable')} "
        f"mount_ns={mount_namespace}")


def _qemu_path_walk(path: pathlib.Path) -> str:
    """Describe each parent directory and the first failed path lookup."""
    if not path.is_absolute():
        return "path_walk=non-absolute"
    path_only = getattr(os, "O_PATH", 0)
    if not path_only:
        return "path_walk=O_PATH-unavailable"
    directory_flags = path_only | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    current = pathlib.Path(path.anchor)
    entries: list[str] = []
    parent_fd = -1
    try:
        parent_fd = os.open(current, directory_flags)
        info = os.fstat(parent_fd)
        entries.append(f"{current}[uid={info.st_uid},gid={info.st_gid},mode="
                       f"{stat.S_IMODE(info.st_mode):04o}]")
        for component in path.parts[1:-1]:
            current /= component
            try:
                child_fd = os.open(current, directory_flags)
            except OSError as error:
                entries.append(
                    f"first_failed_component={current} blocked_by={current.parent} "
                    f"errno={error.errno}:{errno.errorcode.get(error.errno, 'UNKNOWN')}")
                return "path_walk=" + ";".join(entries)
            try:
                os.close(parent_fd)
            except OSError:
                pass
            parent_fd = child_fd
            info = os.fstat(parent_fd)
            entries.append(f"{current}[uid={info.st_uid},gid={info.st_gid},mode="
                           f"{stat.S_IMODE(info.st_mode):04o}]")
        try:
            info = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
        except OSError as error:
            entries.append(
                f"first_failed_component={path} blocked_by={current} "
                f"errno={error.errno}:{errno.errorcode.get(error.errno, 'UNKNOWN')}")
        else:
            entries.append(f"open_failed_component={path} visible_uid={info.st_uid} "
                           f"visible_gid={info.st_gid} visible_mode="
                           f"{stat.S_IMODE(info.st_mode):04o}")
        return "path_walk=" + ";".join(entries)
    except OSError as error:
        return ("path_walk=unavailable:"
                f"{error.errno}:{errno.errorcode.get(error.errno, 'UNKNOWN')}")
    finally:
        if parent_fd >= 0:
            try:
                os.close(parent_fd)
            except OSError:
                pass


def _qemu_mount_context(path: pathlib.Path) -> str:
    """Report only the mount namespace entry covering this fixed asset path."""
    try:
        namespace = os.readlink("/proc/self/ns/mnt")
        with open("/proc/self/mountinfo", encoding="ascii", errors="replace") as mountinfo:
            rows = mountinfo.read(1024 * 1024).splitlines()
    except OSError:
        return "mount_context=unavailable"
    candidates = []
    for row in rows[:4096]:
        before, separator, after = row.partition(" - ")
        fields = before.split()
        if not separator or len(fields) < 6:
            continue
        mountpoint = fields[4].replace("\\040", " ").replace("\\011", "\t")
        if path == pathlib.Path(mountpoint) or str(path).startswith(
                mountpoint.rstrip("/") + "/"):
            candidates.append((len(mountpoint), fields[0], mountpoint,
                               fields[5], after.split()[:2]))
    if not candidates:
        return f"mount_ns={namespace} mount_context=not-found"
    _length, mount_id, mountpoint, options, filesystem = max(candidates)
    fs = ",".join(filesystem)
    return (f"mount_ns={namespace} mount_id={mount_id} mountpoint={mountpoint} "
            f"mount_options={options} filesystem={fs}")


def _qemu_open_failure(path: pathlib.Path, access: int, error: OSError) -> str:
    access_name = {os.O_RDONLY: "O_RDONLY", os.O_WRONLY: "O_WRONLY",
                   os.O_RDWR: "O_RDWR"}.get(access, str(access))
    flags = f"{access_name}|O_NOFOLLOW|O_CLOEXEC"
    context = _qemu_process_context()
    ancestry = _qemu_path_walk(path)
    mount = _qemu_mount_context(path)
    message = (
        f"QEMU asset open failed: syscall=os.open flags={flags} path={path} "
        f"errno={error.errno}:{errno.errorcode.get(error.errno, 'UNKNOWN')} "
        f"identity=({context}) {ancestry} {mount}")
    return message[:2048]


def _open_qemu_asset(path: pathlib.Path, *, uid: int, gid: int, mode: int,
                     access: int, identity: tuple[int, int] | None = None,
                     require_group_access: bool = False) -> int:
    try:
        fd = os.open(path, access | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise Refused(_qemu_open_failure(path, access, error)) from error
    try:
        info = os.fstat(fd)
        access_mode = fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE
        opened_path = os.readlink(f"/proc/self/fd/{fd}")
        group_access = gid == os.getegid() or gid in os.getgroups()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != uid or info.st_gid != gid
                or stat.S_IMODE(info.st_mode) != mode or access_mode != access
                or opened_path != str(path)
                or (identity is not None and (info.st_dev, info.st_ino) != identity)
                or (require_group_access and not group_access)):
            raise Refused(f"QEMU asset identity, access, or pin is unsafe: {path.name}")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _load_profile_provision(instance):
    """Reuse profile-control's manifest-verified module under its SHA lease.

    profile-control's QEMU service verifies the complete runtime manifest and
    loads the provisioner before entering this service-user launch path. It
    retains that SHA's shared lease through the launch, so this function must
    never perform an independent import or fall back to another library.
    """
    if (getattr(instance, "kind", None) != "profile"
            or not isinstance(getattr(instance, "runtime_sha", None), str)
            or re.fullmatch(r"[0-9a-f]{40}", instance.runtime_sha) is None):
        raise Refused("profile QEMU provisioner has no selected runtime identity")
    module_path = pathlib.Path(__file__).resolve().with_name("parent-provision.py")
    runtime_root = module_path.parent.parent.parent
    if (module_path.parent.name != "vm" or module_path.parent.parent.name != "lib"
            or runtime_root.name != instance.runtime_sha):
        raise Refused("profile QEMU provisioner is outside its selected runtime SHA")
    name = f"profile_control_provision_runtime_{instance.runtime_sha}"
    module = sys.modules.get(name)
    if (module is None or pathlib.Path(getattr(module, "__file__", "")) != module_path
            or getattr(module, "__name__", None) != name):
        raise Refused("profile QEMU provisioner has no verified selected-SHA lease")
    return module


def _open_profile_qemu_assets(instance, artifacts: dict,
                              service: pwd.struct_passwd) -> tuple[int, int, int]:
    provision = _load_profile_provision(instance)
    opened: list[int] = []
    try:
        disk = artifacts["disk"]
        seed = artifacts["seed"]
        disk_fd = _open_qemu_asset(
            instance.disk, uid=service.pw_uid, gid=service.pw_gid, mode=0o600,
            access=os.O_RDWR, identity=(disk["device"], disk["inode"]))
        opened.append(disk_fd)
        base_fd = _open_qemu_asset(
            instance.base_path, uid=0, gid=0, mode=0o444, access=os.O_RDONLY)
        opened.append(base_fd)
        seed_fd = _open_qemu_asset(
            instance.seed, uid=service.pw_uid, gid=service.pw_gid, mode=0o600,
            access=os.O_RDONLY, identity=(seed["device"], seed["inode"]))
        opened.append(seed_fd)

        overlay = provision.inspect_profile_overlay_fd(
            disk_fd, expected_base=str(instance.base_path),
            expected_identity=(disk["device"], disk["inode"]),
            expected_uid=service.pw_uid)
        if (overlay["virtual_size"] != disk["virtual_size"]
                or not 0 < overlay["allocated_bytes"] < overlay["virtual_size"]):
            raise Refused("profile overlay geometry or allocation differs from its protected pin")
        provision.verify_approved_profile_base_fd(
            base_fd, expected_path=str(instance.base_path))
        if _sha256_open_fd(provision, seed_fd) != seed["sha256"]:
            raise Refused("profile cloud-init seed digest differs from its protected pin")

        for name, mode in (("host_private", 0o600), ("host_public", 0o644)):
            record = artifacts[name]
            fd = _open_qemu_asset(
                instance.host_key if name == "host_private"
                else pathlib.Path(str(instance.host_key) + ".pub"),
                uid=service.pw_uid, gid=service.pw_gid, mode=mode,
                access=os.O_RDONLY, identity=(record["device"], record["inode"]))
            try:
                if "sha256" in record and _sha256_open_fd(provision, fd) != record["sha256"]:
                    raise Refused("profile host public key differs from its protected pin")
            finally:
                os.close(fd)
        return disk_fd, base_fd, seed_fd
    except provision.Refused as error:
        for fd in opened:
            os.close(fd)
        raise Refused(f"profile QEMU asset verification failed: {error}") from error
    except BaseException:
        for fd in opened:
            os.close(fd)
        raise


def _sha256_open_fd(provision, fd: int) -> str:
    return provision._sha256_fd(fd)


def prepare_qemu_launch(instance=INSTANCE, *, profile_artifacts: dict | None = None
                        ) -> tuple[list[str], tuple[int, ...]]:
    """Validate launch policy and open every QEMU asset as its VM identity."""
    if instance.kind not in ("singleton", "profile"):
        raise Refused("unsupported QEMU instance kind")
    if (instance.kind == "singleton") != (profile_artifacts is None):
        raise Refused("QEMU asset pins do not match the selected instance kind")
    try:
        service = pwd.getpwnam(instance.vm_user)
    except KeyError as error:
        raise Refused("QEMU service identity is unavailable") from error
    if (service.pw_uid == 0 or os.geteuid() != service.pw_uid
            or os.getegid() != service.pw_gid
            or (instance.vm_uid is not None and instance.vm_uid != service.pw_uid)
            or (instance.vm_gid is not None and instance.vm_gid != service.pw_gid)):
        raise Refused("QEMU preparation must run as the mapped VM service identity")

    _verify_kvm_access()
    _validate_runtime_directory(instance.qmp_runtime, service_uid=service.pw_uid)
    if instance.kind == "singleton":
        _verify_workspace_share(instance)
    else:
        if instance.workspace_path is None:
            raise Refused("named profile has no protected host workspace assignment")
        _verify_workspace_share(instance)
    try:
        if instance.qmp_socket.exists() or instance.qmp_socket.is_symlink():
            raise Refused("preserving pre-existing QMP socket evidence")
        _validate_metrics_socket(instance.metrics_socket, service_uid=service.pw_uid,
                                 service_gid=service.pw_gid)
    except OSError as error:
        raise Refused("private QMP runtime is inaccessible to its VM identity") from error
    proxy = read_proxy_port(instance.proxy_port)

    opened: tuple[int, ...] = ()
    try:
        if instance.kind == "singleton":
            disk_fd = _open_qemu_asset(
                instance.disk, uid=service.pw_uid, gid=service.pw_gid,
                mode=0o600, access=os.O_RDWR)
            opened = (disk_fd,)
            seed_gid = grp.getgrnam(service.pw_name).gr_gid
            seed_fd = _open_qemu_asset(
                instance.seed, uid=0, gid=seed_gid, mode=0o640,
                access=os.O_RDONLY, require_group_access=True)
            opened = (*opened, seed_fd)
            base_fd = None
            seed_mode = 0o640
        else:
            if not isinstance(profile_artifacts, dict) or instance.base_path is None:
                raise Refused("profile QEMU asset pins are incomplete")
            disk_fd, base_fd, seed_fd = _open_profile_qemu_assets(
                instance, profile_artifacts, service)
            opened = (disk_fd, base_fd, seed_fd)
            seed_mode = 0o600

        module_path = pathlib.Path(__file__).with_name("parent-qemu.py")
        spec = importlib.util.spec_from_file_location("system_parent_qemu", module_path)
        if spec is None or spec.loader is None:
            raise Refused("shared QEMU argv builder is unavailable")
        builder = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(builder)
        argv = builder.build_system_qemu_argv(
            executable="/usr/bin/qemu-system-x86_64", disk_fd=disk_fd,
            base_fd=base_fd, seed_fd=seed_fd, seed_mode=seed_mode,
            ssh_port=instance.ssh_port, proxy_port=proxy,
            qmp_socket=str(instance.qmp_socket), vm_name=instance.name,
            virtiofs_socket=(str(instance.workspace_socket)
                             if instance.kind == "singleton" or instance.workspace_path is not None
                             else None),
            cpus=instance.cpus, memory_mib=instance.memory_mib,
            metrics_port=instance.metrics_port,
            metrics_socket=str(instance.metrics_socket))
        return argv, opened
    except BaseException:
        for fd in opened:
            try:
                os.close(fd)
            except OSError:
                pass
        raise


def exec_qemu(instance=INSTANCE, *, lock_fd: int,
              profile_artifacts: dict | None = None) -> None:
    """Drop to an instance's fixed VM identity, prepare by descriptor, exec."""
    if os.geteuid() != 0:
        raise Refused("QEMU service launch must be invoked by its fixed systemd unit")
    _validate_code_lock_fd(lock_fd)
    try:
        service = pwd.getpwnam(instance.vm_user)
        kvm_gid = grp.getgrnam(KVM_GROUP).gr_gid
        supplementary = [kvm_gid]
        if instance.kind == "singleton":
            supplementary.append(grp.getgrnam(CONTROL_GROUP).gr_gid)
    except KeyError as error:
        raise Refused("QEMU service identity or device group is unavailable") from error
    if (service.pw_uid == 0
            or (instance.vm_uid is not None and instance.vm_uid != service.pw_uid)
            or (instance.vm_gid is not None and instance.vm_gid != service.pw_gid)):
        raise Refused("QEMU service identity differs from its protected instance")
    os.setgroups(sorted(set(supplementary)))
    os.setgid(service.pw_gid)
    os.setuid(service.pw_uid)
    _set_no_new_privs()
    # The fixed singleton unit also declares UMask=0077. Enforce the shared
    # QMP socket contract here for both singleton and independently rendered
    # profile units, after dropping identity and before QEMU creates sockets.
    os.umask(0o077)
    argv: list[str] = []
    descriptors: tuple[int, ...] = ()
    try:
        argv, descriptors = prepare_qemu_launch(
            instance, profile_artifacts=profile_artifacts)
        os.set_inheritable(lock_fd, True)
        os.environ.clear()
        os.environ.update({"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/nonexistent",
                           "LANG": "C", "LC_ALL": "C"})
        os.execv(argv[0], argv)
    finally:
        for fd in descriptors:
            try:
                os.close(fd)
            except OSError:
                pass


def _verify_workspace_share(instance=INSTANCE) -> None:
    workspace_helper = pathlib.Path(__file__).with_name("system-vm-workspace.py")
    spec = importlib.util.spec_from_file_location("system_vm_workspace_policy", workspace_helper)
    if spec is None or spec.loader is None:
        raise Refused("fixed workspace policy helper is unavailable")
    workspace = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = workspace
    spec.loader.exec_module(workspace)
    try:
        if instance.kind == "singleton":
            workspace.verify_service_socket()
        else:
            workspace.verify_profile_service_socket(
                instance.workspace_runtime, instance.workspace_socket,
                owner_uid=instance.owner_uid, vm_gid=instance.vm_gid)
    except workspace.Refused as error:
        raise Refused(f"host workspace share is not ready: {error}") from error
    except OSError as error:
        number = error.errno if type(error.errno) is int and 0 < error.errno <= 4095 else 0
        raise Refused(
            f"host workspace share is not ready: workspace path inspection failed "
            f"(errno={number})") from error


def exec_metrics(instance=INSTANCE, *, lock_fd: int | None = None) -> None:
    """Run the shared host metrics server for one fixed instance identity."""
    if os.geteuid() != 0 or instance.kind not in ("singleton", "profile"):
        raise Refused("host metrics service launch requires a fixed instance unit")
    if lock_fd is not None:
        _validate_code_lock_fd(lock_fd)
    try:
        service = pwd.getpwnam(instance.vm_user)
    except KeyError as error:
        raise Refused("metrics service identity is unavailable") from error
    if (service.pw_uid == 0 or (instance.vm_uid is not None
                                and instance.vm_uid != service.pw_uid)
            or (instance.vm_gid is not None and instance.vm_gid != service.pw_gid)):
        raise Refused("metrics service identity differs from its protected instance")
    os.setgroups([])
    os.setgid(service.pw_gid)
    os.setuid(service.pw_uid)
    _set_no_new_privs()
    metrics_path = pathlib.Path(__file__).with_name("system-vm-metrics.py")
    if not metrics_path.is_file() or metrics_path.is_symlink():
        raise Refused("fixed host metrics runtime is unavailable")
    os.environ.clear()
    os.environ.update({"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/nonexistent",
                       "LANG": "C", "LC_ALL": "C",
                       "LM_VM_METRICS_SOCKET": str(instance.metrics_socket)})
    if lock_fd is not None:
        os.set_inheritable(lock_fd, True)
    os.execv("/usr/bin/python3", ["/usr/bin/python3", "-I", str(metrics_path)])


def read_proxy_port(port: int | None = None) -> int:
    """Probe a fixed loopback listener; profiles may supply their derived port."""
    port = PROXY_PORT if port is None else port
    if type(port) is not int or not 1024 <= port <= 65535:
        raise Refused("restricted egress proxy port is outside its fixed unprivileged range")
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            pass
    except OSError as error:
        raise Refused("restricted egress proxy is not accepting connections") from error
    return port


def _recv_qmp_line(client: socket.socket, deadline: float, buffer: bytearray) -> dict:
    while b"\n" not in buffer:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise Refused("QMP exchange exceeded its bounded deadline")
        client.settimeout(remaining)
        chunk = client.recv(min(4096, 65536 - len(buffer)))
        if not chunk:
            raise Refused("QMP peer closed before completing its response")
        buffer.extend(chunk)
        if len(buffer) > 65536:
            raise Refused("QMP response exceeded its fixed size bound")
    line, _, remainder = buffer.partition(b"\n")
    buffer[:] = remainder
    try:
        value = json.loads(line)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise Refused("QMP peer returned malformed JSON") from error
    if not isinstance(value, dict):
        raise Refused("QMP peer returned an invalid message")
    return value


def _open_qmp_peer(pid: int, *, qmp_runtime: pathlib.Path,
                   qmp_socket_path: pathlib.Path, service_uid: int,
                   deadline: float, pidfd: int, service_gid: int | None = None):
    _check_qmp_pidfd(pidfd)
    _validate_runtime_directory(qmp_runtime, service_uid=service_uid)
    if qmp_socket_path != qmp_runtime / "qmp.sock":
        raise Refused("QMP socket is outside its fixed private runtime directory")
    if service_gid is None:
        try:
            service_gid = pwd.getpwuid(service_uid).pw_gid
        except KeyError as error:
            raise Refused("QMP service group is unavailable") from error
    _validate_qmp_socket_metadata(
        qmp_socket_path, service_uid=service_uid, service_gid=service_gid)
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        client.settimeout(min(2.0, max(0.1, deadline - time.monotonic())))
        client.connect(str(qmp_socket_path))
        peer = struct.unpack("3i", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if peer[0] != pid or peer[1] != service_uid:
            raise Refused("QMP peer differs from the exact QEMU PID and service identity")
        _check_qmp_pidfd(pidfd)
        buffer = bytearray()
        if not isinstance(_recv_qmp_line(client, deadline, buffer).get("QMP"), dict):
            raise Refused("QMP peer did not send its protocol greeting")
        client.settimeout(max(0.1, deadline - time.monotonic()))
        client.sendall((json.dumps({"execute": "qmp_capabilities"}, separators=(",", ":"))
                        + "\r\n").encode())
        while True:
            response = _recv_qmp_line(client, deadline, buffer)
            if "event" in response:
                continue
            if "error" in response or not isinstance(response.get("return"), dict):
                raise Refused("QMP rejected its fixed capability negotiation")
            break
        return client, pidfd, buffer
    except (OSError, TimeoutError):
        client.close()
        raise Refused("identity-bound QMP connection could not be completed")
    except BaseException:
        client.close()
        raise


def _check_qmp_pidfd(pidfd: int) -> None:
    poller = select.poll()
    poller.register(pidfd, select.POLLIN | select.POLLHUP | select.POLLERR)
    if poller.poll(0):
        raise Refused("QEMU MainPID exited during identity-bound QMP operation")


def _validate_qmp_socket_metadata(path: pathlib.Path, *, service_uid: int,
                                  service_gid: int):
    """Use the shared instance policy for live QMP socket metadata."""
    try:
        return INSTANCE_POLICY.validate_qmp_socket(
            path, uid=service_uid, gid=service_gid)
    except INSTANCE_POLICY.InvalidInstance as error:
        raise Refused(str(error)) from error


def qmp_powerdown_and_wait(pid: int, *, timeout_seconds: float = QMP_STOP_TIMEOUT,
                           qmp_runtime: pathlib.Path | None = None,
                           qmp_socket_path: pathlib.Path | None = None,
                           service_uid: int | None = None,
                           service_gid: int | None = None) -> None:
    """Send identity-bound QMP powerdown and wait for actual QEMU process exit."""
    if type(pid) is not int or pid <= 1 or not 0 < timeout_seconds <= 20:
        raise Refused("invalid fixed QMP stop request")
    qmp_runtime = QMP_RUNTIME if qmp_runtime is None else pathlib.Path(qmp_runtime)
    qmp_socket_path = QMP_SOCKET_PATH if qmp_socket_path is None else pathlib.Path(qmp_socket_path)
    service_uid = os.geteuid() if service_uid is None else service_uid
    if service_gid is None:
        try:
            service_gid = pwd.getpwuid(service_uid).pw_gid
        except KeyError as error:
            raise Refused("QMP service group is unavailable") from error
    try:
        pidfd = os.pidfd_open(pid, 0)
    except OSError as error:
        # systemd can race ExecStop after QEMU has already exited.
        if error.errno == errno.ESRCH:
            return
        raise Refused("could not bind shutdown to the systemd MainPID") from error
    deadline = time.monotonic() + timeout_seconds
    client = None
    try:
        client, pidfd, buffer = _open_qmp_peer(
            pid, qmp_runtime=qmp_runtime, qmp_socket_path=qmp_socket_path,
            service_uid=service_uid, service_gid=service_gid,
            deadline=deadline, pidfd=pidfd)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise Refused("QMP exchange exceeded its bounded deadline")
        client.settimeout(remaining)
        client.sendall((json.dumps({"execute": "system_powerdown"}, separators=(",", ":"))
                        + "\r\n").encode())
        while True:
            response = _recv_qmp_line(client, deadline, buffer)
            if "event" in response:
                continue
            if "error" in response or not isinstance(response.get("return"), dict):
                raise Refused("QMP rejected fixed graceful-shutdown command")
            break
        poller = select.poll()
        poller.register(pidfd, select.POLLIN | select.POLLHUP | select.POLLERR)
        remaining_ms = max(0, int((deadline - time.monotonic()) * 1000))
        if not poller.poll(remaining_ms):
            raise Refused("QEMU did not exit after bounded QMP system_powerdown; systemd KILL fallback required")
    except (OSError, TimeoutError) as error:
        raise Refused("could not complete identity-bound bounded QMP shutdown") from error
    finally:
        if client is not None:
            client.close()
        os.close(pidfd)


def qmp_query_status(pid: int, *, qmp_runtime: pathlib.Path | None = None,
                     qmp_socket_path: pathlib.Path | None = None,
                     service_uid: int | None = None,
                     service_gid: int | None = None,
                     timeout_seconds: float = 2.0) -> dict[str, bool | str]:
    """Return only allowlisted QMP status fields from the identity-pinned peer."""
    if type(pid) is not int or pid <= 1 or not 0 < timeout_seconds <= 5:
        raise Refused("invalid bounded QMP observation request")
    qmp_runtime = QMP_RUNTIME if qmp_runtime is None else pathlib.Path(qmp_runtime)
    qmp_socket_path = QMP_SOCKET_PATH if qmp_socket_path is None else pathlib.Path(qmp_socket_path)
    service_uid = os.geteuid() if service_uid is None else service_uid
    if service_gid is None:
        try:
            service_gid = pwd.getpwuid(service_uid).pw_gid
        except KeyError as error:
            raise Refused("QMP service group is unavailable") from error
    deadline = time.monotonic() + timeout_seconds
    try:
        pidfd = os.pidfd_open(pid, 0)
    except OSError as error:
        raise Refused("could not bind QMP observation to the exact QEMU PID") from error
    try:
        client, pidfd, buffer = _open_qmp_peer(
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
                raise Refused("QMP status observation was rejected")
            status = result.get("status")
            running = result.get("running")
            single_step = result.get("singlestep")
            if (not isinstance(status, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", status)
                    or type(running) is not bool or type(single_step) is not bool):
                raise Refused("QMP status observation has an invalid fixed schema")
            return {"status": status, "running": running, "singlestep": single_step}
    finally:
        client.close()
        os.close(pidfd)


def _proxy_ready() -> None:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            if read_proxy_port() == PROXY_PORT:
                return
        except (OSError, Refused, KeyError):
            time.sleep(0.1)
    raise Refused("restricted proxy did not publish the fixed accepting listener")


def guest_ssh_argv(*, ssh_port: int, identity_file: pathlib.Path,
                   known_hosts: pathlib.Path, tty: bool = False) -> list[str]:
    """Build the one strict host-key-pinned SSH command used by every VM instance."""
    if type(ssh_port) is not int or not 1024 <= ssh_port <= 65535:
        raise Refused("guest SSH port is outside its fixed unprivileged range")
    for label, path in (("identity", identity_file), ("known-hosts", known_hosts)):
        text = os.fspath(path)
        if not isinstance(text, str) or not text.startswith("/") or any(
                character in text for character in ("\0", "\n", "\r")):
            raise Refused(f"guest SSH {label} path is not a fixed absolute path")
    return ["/usr/bin/ssh", "-F", "/dev/null", *( ["-tt"] if tty else ["-T"]),
            "-p", str(ssh_port), "-i", str(identity_file),
            "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
            "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known_hosts}",
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ProxyCommand=none",
             "-o", "ProxyJump=none", "-o", "ConnectTimeout=5", "-o", "ClearAllForwardings=yes",
             "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "PermitLocalCommand=no",
             "-o", "EscapeChar=none",
             "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "PubkeyAcceptedAlgorithms=ssh-ed25519",
            "-o", "CheckHostIP=no", "-o", "UpdateHostKeys=no", "--", "mester@127.0.0.1"]


def _read_guest_ssh_asset(path: pathlib.Path, *, expected_uid: int | None,
                          mode: int, limit: int, group: str | None = None) -> bytes:
    if expected_uid is None:
        _require_fixed_file(path, uid=0, mode=mode, group=group)
    else:
        try:
            before = os.lstat(path)
        except OSError as error:
            raise Refused("profile guest SSH identity is unavailable") from error
        if (not stat.S_ISREG(before.st_mode) or stat.S_ISLNK(before.st_mode)
                or before.st_uid != expected_uid or stat.S_IMODE(before.st_mode) != mode
                or before.st_nlink != 1 or before.st_size > limit):
            raise Refused("profile guest SSH identity has unsafe owner, mode, or size")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != mode
                or (expected_uid is not None and info.st_uid != expected_uid)
                or info.st_size > limit):
            raise Refused("guest SSH credential changed while opening")
        data = bytearray()
        while len(data) <= limit:
            chunk = os.read(fd, min(4096, limit + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        if len(data) > limit:
            raise Refused("guest SSH credential exceeds its fixed size bound")
        return bytes(data)
    finally:
        os.close(fd)


def _write_guest_ssh_stage(path: pathlib.Path, payload: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600)
    try:
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise Refused("temporary guest SSH credential write made no progress")
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)


def _stop_guest_ssh_process(process: subprocess.Popen, *, process_group: bool = True) -> None:
    """Stop and reap SSH, signaling a group only when this runner owns it."""
    if not process_group:
        # Interactive SSH shares the caller's controlling terminal and process
        # group. Signal only the child; its PID is not an owned process-group ID.
        if process.poll() is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                pass
        return

    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    if process.poll() is None:
        try:
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            pass
    # The ssh leader can exit while a local descendant still holds its group.
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        # The private group may have disappeared between poll and signal.
        # A still-live leader can still be safely targeted by its child PID.
        if process.poll() is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass
    if process.poll() is None:
        process.wait(timeout=1)


def _raise_if_guest_command_cancelled(cancellation_state: dict | None) -> None:
    if cancellation_state is not None and cancellation_state["signum"] is not None:
        raise _GuestCommandCancelled(cancellation_state["signum"])


def _run_guest_ssh(argv: list[str], *, tty: bool, timeout: float,
                   capture_limit: int | None, capture_stderr_limit: int,
                   forward_stdin: bool = False,
                   terminal_fd: int | None = None,
                   cancellation_state: dict | None = None,
                   on_exec_started=None):
    if capture_limit is not None and (
            type(capture_limit) is not int or not 0 < capture_limit <= GUEST_COMPAT_MAX_OUTPUT):
        raise Refused("bounded guest inspection output limit is invalid")
    if type(capture_stderr_limit) is not int or not 0 <= capture_stderr_limit <= 8192:
        raise Refused("bounded guest SSH diagnostic output limit is invalid")
    if tty and (capture_limit is not None or capture_stderr_limit):
        raise Refused("interactive guest SSH cannot capture output")
    if terminal_fd is not None:
        if (not tty or type(terminal_fd) is not int or terminal_fd < 0
                or not os.isatty(terminal_fd)):
            raise Refused("interactive guest SSH terminal descriptor is invalid")
    if forward_stdin and (tty or capture_limit is not None or capture_stderr_limit):
        raise Refused("guest command stdin requires uncaptured noninteractive SSH")
    # Interactive SSH must remain in the caller's foreground process group so
    # the controlling TTY delivers SIGINT/SIGWINCH and OpenSSH forwards them.
    # Noninteractive commands keep their private group for bounded cleanup.
    own_process_group = not tty

    if capture_limit is None and capture_stderr_limit == 0:
        process = None
        try:
            process = subprocess.Popen(
                argv,
                stdin=(terminal_fd if terminal_fd is not None else
                       None if tty or forward_stdin else subprocess.DEVNULL),
                stdout=terminal_fd if terminal_fd is not None else None,
                stderr=terminal_fd if terminal_fd is not None else None,
                start_new_session=own_process_group, close_fds=True)
            if on_exec_started is not None:
                on_exec_started()
            # Popen can return a live child after a signal was recorded during
            # acquisition. Check before waiting or forwarding any more input.
            _raise_if_guest_command_cancelled(cancellation_state)
            if cancellation_state is None:
                return process.wait(timeout=timeout)
            deadline = time.monotonic() + timeout
            while True:
                _raise_if_guest_command_cancelled(cancellation_state)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(argv, timeout)
                try:
                    return_code = process.wait(timeout=min(0.1, remaining))
                except subprocess.TimeoutExpired:
                    continue
                _raise_if_guest_command_cancelled(cancellation_state)
                return return_code
        except subprocess.TimeoutExpired as error:
            if process is not None:
                _stop_guest_ssh_process(process, process_group=own_process_group)
            raise subprocess.TimeoutExpired(argv, timeout) from error
        except BaseException:
            if process is not None:
                _stop_guest_ssh_process(process, process_group=own_process_group)
            raise

    process = None
    streams = {}
    outputs: dict[str, bytearray] = {"stdout": bytearray(), "stderr": bytearray()}
    selector = selectors.DefaultSelector()
    try:
        process = subprocess.Popen(
            argv, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE if capture_limit is not None else subprocess.DEVNULL,
            stderr=subprocess.PIPE if capture_stderr_limit else subprocess.DEVNULL,
            close_fds=True, start_new_session=True)
        _raise_if_guest_command_cancelled(cancellation_state)
        if process.stdout is not None:
            streams[process.stdout.fileno()] = ("stdout", capture_limit)
        if process.stderr is not None:
            streams[process.stderr.fileno()] = ("stderr", capture_stderr_limit)
        for stream in (process.stdout, process.stderr):
            if stream is not None:
                selector.register(stream, selectors.EVENT_READ)
                os.set_blocking(stream.fileno(), False)
        deadline = time.monotonic() + timeout
        while True:
            _raise_if_guest_command_cancelled(cancellation_state)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise GuestSSHTimeout("bounded guest SSH request timed out",
                                      stderr=bytes(outputs["stderr"]))
            if selector.get_map():
                events = selector.select(min(remaining, 0.1))
                _raise_if_guest_command_cancelled(cancellation_state)
                if not events and process.poll() is not None:
                    # Drain to EOF; a child can exit with buffered pipe data.
                    continue
                for key, _ in events:
                    _raise_if_guest_command_cancelled(cancellation_state)
                    label, limit = streams[key.fd]
                    try:
                        chunk = os.read(key.fd, 4096)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    target = outputs[label]
                    remaining_capacity = (None if limit is None
                                          else max(0, limit - len(target)))
                    if remaining_capacity is not None:
                        target.extend(chunk[:remaining_capacity])
                    if (label == "stdout" and remaining_capacity is not None
                            and len(chunk) > remaining_capacity):
                        raise Refused("fixed guest compatibility response exceeded its bound")
                continue
            # Pipe EOF can precede process exit; keep cancellation and timeout
            # checks bounded while waiting for the leader in that case too.
            try:
                return_code = process.wait(timeout=min(0.1, remaining))
            except subprocess.TimeoutExpired:
                continue
            _raise_if_guest_command_cancelled(cancellation_state)
            break
    except subprocess.TimeoutExpired as error:
        if process is not None:
            _stop_guest_ssh_process(process)
        raise GuestSSHTimeout("bounded guest SSH request timed out",
                              stderr=bytes(outputs["stderr"])) from error
    except BaseException:
        if process is not None:
            _stop_guest_ssh_process(process)
        raise
    finally:
        selector.close()
        if process is not None:
            for stream in (process.stdout, process.stderr):
                if stream is not None:
                    stream.close()
    if capture_limit is not None and capture_stderr_limit:
        return return_code, bytes(outputs["stdout"]), bytes(outputs["stderr"])
    if capture_limit is not None:
        return return_code, bytes(outputs["stdout"])
    return return_code, bytes(outputs["stderr"])


def _guest_ssh(command: str, *, tty: bool = False, timeout: float = 20,
               capture_limit: int | None = None, capture_stderr_limit: int = 0,
                forward_stdin: bool = False,
                terminal_fd: int | None = None,
                cancellation_state: dict | None = None,
                on_exec_started=None,
                ssh_port: int = SSH_PORT, identity_file: pathlib.Path = CONTROL_KEY,
               known_hosts: pathlib.Path = KNOWN_HOSTS,
               expected_identity_uid: int | None = None,
               runtime_directory: pathlib.Path | None = None,
               expected_runtime_uid: int | None = None):
    identity_mode = 0o640 if expected_identity_uid is None else 0o600
    identity_group = CONTROL_GROUP if expected_identity_uid is None else None
    known_hosts_mode = 0o644 if expected_identity_uid is None else 0o600
    identity = _read_guest_ssh_asset(identity_file, expected_uid=expected_identity_uid,
                                     mode=identity_mode, limit=16 * 1024,
                                     group=identity_group)
    known = _read_guest_ssh_asset(known_hosts, expected_uid=expected_identity_uid,
                                  mode=known_hosts_mode, limit=4096)
    current_uid = os.getuid()
    if runtime_directory is None:
        service_uid = pwd.getpwnam(SERVICE_USER).pw_uid
        runtime = (QMP_RUNTIME if current_uid == service_uid
                   else pathlib.Path(f"/run/user/{current_uid}"))
    else:
        runtime = runtime_directory
    runtime_owner = (expected_runtime_uid if expected_runtime_uid is not None else current_uid)
    try:
        runtime_info = os.lstat(runtime)
    except OSError as error:
        raise Refused("private SSH identity runtime is unavailable") from error
    if (not stat.S_ISDIR(runtime_info.st_mode) or stat.S_ISLNK(runtime_info.st_mode)
            or runtime_info.st_uid != runtime_owner or stat.S_IMODE(runtime_info.st_mode) != 0o700):
        raise Refused("private SSH identity runtime has unsafe owner or mode")
    key_dir = runtime / f"lm-system-ssh-{secrets.token_hex(12)}"
    identity_path = key_dir / "identity"
    known_path = key_dir / "known_hosts"
    try:
        # Keep the full staging lifecycle inside the signal-unwind scope.
        key_dir.mkdir(mode=0o700)
        _write_guest_ssh_stage(identity_path, identity)
        _write_guest_ssh_stage(known_path, known)
        _raise_if_guest_command_cancelled(cancellation_state)
        ssh = guest_ssh_argv(ssh_port=ssh_port, identity_file=identity_path,
                             known_hosts=known_path, tty=tty) + [command]
        _raise_if_guest_command_cancelled(cancellation_state)
        return _run_guest_ssh(ssh, tty=tty, timeout=timeout, forward_stdin=forward_stdin,
                              terminal_fd=terminal_fd,
                              cancellation_state=cancellation_state,
                              on_exec_started=on_exec_started,
                              capture_limit=capture_limit,
                              capture_stderr_limit=capture_stderr_limit)
    finally:
        for path in (identity_path, known_path):
            try:
                info = os.lstat(path)
            except FileNotFoundError:
                continue
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != current_uid
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                raise Refused("temporary SSH credential changed; preserving the evidence")
            os.unlink(path)
        try:
            os.rmdir(key_dir)
        except FileNotFoundError:
            pass


def run_interactive_guest_ssh(command: str, *, terminal_fd: int,
                              on_exec_started=None,
                              ssh_port: int = SSH_PORT,
                              identity_file: pathlib.Path = CONTROL_KEY,
                              known_hosts: pathlib.Path = KNOWN_HOSTS,
                              expected_identity_uid: int | None = None,
                              runtime_directory: pathlib.Path | None = None,
                              expected_runtime_uid: int | None = None) -> int:
    """Run strict pinned interactive SSH through an explicit terminal FD."""
    if not isinstance(command, str) or not command or "\0" in command:
        raise Refused("interactive guest SSH command is invalid")
    if type(terminal_fd) is not int or terminal_fd < 0 or not os.isatty(terminal_fd):
        raise Refused("interactive guest SSH requires a terminal descriptor")
    return _guest_ssh(
        command, tty=True, timeout=24 * 3600, terminal_fd=terminal_fd,
        on_exec_started=on_exec_started,
        ssh_port=ssh_port, identity_file=identity_file, known_hosts=known_hosts,
        expected_identity_uid=expected_identity_uid,
        runtime_directory=runtime_directory, expected_runtime_uid=expected_runtime_uid)


def guest_command_shell_line(command_argv: list[str] | tuple[str, ...],
                             timeout_seconds: int) -> str:
    """Validate argv and bound it with the pinned guest's GNU coreutils timeout."""
    if (not isinstance(command_argv, (list, tuple))
            or not 1 <= len(command_argv) <= GUEST_COMMAND_ARGUMENT_LIMIT
            or not command_argv[0]
            or any(not isinstance(argument, str) or "\0" in argument
                   or any((ord(character) < 0x20 and character not in "\n\t")
                          or ord(character) == 0x7f
                          for character in argument)
                   for argument in command_argv)):
        raise Refused("guest command must contain a bounded nonempty argv without NUL bytes")
    if (isinstance(timeout_seconds, bool) or type(timeout_seconds) is not int
            or not 1 <= timeout_seconds <= GUEST_COMMAND_TIMEOUT_MAX):
        raise Refused("guest command timeout is outside its fixed 1..3600 second bound")
    try:
        argument_bytes = sum(len(argument.encode("utf-8", errors="strict"))
                             for argument in command_argv)
    except UnicodeError as error:
        raise Refused("guest command argv is not valid UTF-8") from error
    if argument_bytes > GUEST_COMMAND_BYTES_LIMIT:
        raise Refused("guest command argv exceeds its fixed byte bound")
    bounded_argv = [
        GUEST_TIMEOUT_BINARY, f"--signal={GUEST_COMMAND_REMOTE_TIMEOUT_SIGNAL}",
        f"{timeout_seconds}s", *command_argv,
    ]
    command = shlex.join(bounded_argv)
    if len(command.encode("utf-8")) > GUEST_COMMAND_SHELL_BYTES_LIMIT:
        raise Refused("safely quoted guest command exceeds its fixed byte bound")
    return command


def run_guest_command(command_argv: list[str] | tuple[str, ...], *,
                      timeout_seconds: int = 300, ssh_port: int = SSH_PORT,
                      identity_file: pathlib.Path = CONTROL_KEY,
                      known_hosts: pathlib.Path = KNOWN_HOSTS,
                      expected_identity_uid: int | None = None,
                      runtime_directory: pathlib.Path | None = None,
                      expected_runtime_uid: int | None = None) -> int:
    """Run one bounded guest argv over strict, noninteractive SSH.

    The remote shell interprets only the shlex-quoted guest argv. Local host
    process creation always uses a fixed argv vector; stdin/stdout/stderr are
    inherited unchanged, and OpenSSH is explicitly told not to allocate a TTY.
    """
    command = guest_command_shell_line(command_argv, timeout_seconds)
    previous_handlers = {}
    cancellation = {"signum": None}

    def cancel(signum, _frame):
        if cancellation["signum"] is not None:
            return
        cancellation["signum"] = signum

    result = None
    timed_out = False
    try:
        for watched in GUEST_COMMAND_CANCELLATION_SIGNALS:
            previous_handlers[watched] = signal.getsignal(watched)
        for watched in GUEST_COMMAND_CANCELLATION_SIGNALS:
            signal.signal(watched, cancel)
        try:
            result = _guest_ssh(
                command, tty=False,
                # Remote GNU timeout hard-kills its process group at the deadline.
                # Allow OpenSSH to report that abrupt close; a still-blocked local
                # transport is separately bounded by this additional grace.
                timeout=(timeout_seconds + GUEST_COMMAND_TRANSPORT_GRACE_SECONDS),
                forward_stdin=True, ssh_port=ssh_port, identity_file=identity_file,
                cancellation_state=cancellation,
                known_hosts=known_hosts, expected_identity_uid=expected_identity_uid,
                runtime_directory=runtime_directory,
                expected_runtime_uid=expected_runtime_uid)
        except _GuestCommandCancelled:
            pass
        except (GuestSSHTimeout, subprocess.TimeoutExpired):
            timed_out = True
    finally:
        for watched, handler in previous_handlers.items():
            signal.signal(watched, handler)
    if cancellation["signum"] is not None:
        return 128 + cancellation["signum"]
    if timed_out:
        print(f"guest command timed out after {timeout_seconds} seconds", file=sys.stderr)
        return 124
    assert result is not None
    return result


def _browser_auth() -> int:
    """Use the maintained bounded browser bridge against this fixed guest."""
    uid = os.getuid()
    runtime = pathlib.Path(f"/run/user/{uid}")
    try:
        runtime_info = os.lstat(runtime)
    except OSError as error:
        raise Refused("private per-user runtime directory is unavailable for browser auth") from error
    if (not stat.S_ISDIR(runtime_info.st_mode) or stat.S_ISLNK(runtime_info.st_mode)
            or runtime_info.st_uid != uid or stat.S_IMODE(runtime_info.st_mode) != 0o700):
        raise Refused("private per-user runtime directory is unsafe for browser auth")
    _require_fixed_file(CONTROL_KEY, uid=0, mode=0o640, group=CONTROL_GROUP)
    _require_fixed_file(KNOWN_HOSTS, uid=0, mode=0o644)
    run_name = f"a-{secrets.token_hex(12)}"
    run_dir = runtime / run_name
    control_dir = runtime / f"lmv3-{run_name}"
    socket_path = control_dir / "auth-control.sock"
    if len(os.fsencode(socket_path)) >= 100:
        raise Refused("private SSH auth control socket path exceeds the fixed OpenSSH bound")
    run_dir.mkdir(mode=0o700)
    control_dir.mkdir(mode=0o700)
    paths = {name: run_dir / name for name in (
        "identity_file", "known_hosts", "ssh_identity", "callback_port_file", "proof_file")}
    interrupted: list[int] = []
    old_handlers: dict[int, object] = {}

    def defer(signum, _frame):
        if signum not in interrupted:
            interrupted.append(signum)

    for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        old_handlers[signum] = signal.signal(signum, defer)
    result = 1
    try:
        for path, payload in ((paths["identity_file"], CONTROL_KEY.read_bytes()),
                              (paths["known_hosts"], KNOWN_HOSTS.read_bytes())):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                remaining = memoryview(payload)
                while remaining:
                    written = os.write(fd, remaining)
                    if written <= 0:
                        raise Refused("browser-auth credential staging made no progress")
                    remaining = remaining[written:]
                os.fsync(fd)
            finally:
                os.close(fd)
        helper_path = pathlib.Path(__file__).with_name("browser-auth-session.py")
        spec = __import__("importlib.util", fromlist=["spec_from_file_location"]).spec_from_file_location(
            "system_browser_auth_session", helper_path)
        if spec is None or spec.loader is None:
            raise Refused("protected browser auth session helper is unavailable")
        bridge = __import__("importlib.util", fromlist=["module_from_spec"]).module_from_spec(spec)
        spec.loader.exec_module(bridge)
        if not interrupted:
            result = bridge.main([
                "--ssh", "/usr/bin/ssh", "--ssh-port", str(SSH_PORT),
                "--identity-file", str(paths["identity_file"]),
                "--known-hosts", str(paths["known_hosts"]),
                "--control-socket", str(socket_path),
                "--ssh-identity", str(paths["ssh_identity"]),
                "--callback-port-file", str(paths["callback_port_file"]),
                "--proof-file", str(paths["proof_file"]), "--run-dir", str(run_dir),
                "--guest-auth-dir", "/tmp/mester-v3-auth-system-vm",
                "--timeout-seconds", "600", "--output-limit", "65536", "--persistent-parent",
            ])
    finally:
        for path in paths.values():
            try:
                info = os.lstat(path)
            except FileNotFoundError:
                continue
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                raise Refused("browser-auth temporary artifact is unsafe; preserving it")
            os.unlink(path)
        for directory in (control_dir, run_dir):
            try:
                os.rmdir(directory)
            except FileNotFoundError:
                pass
            except OSError as error:
                raise Refused("browser-auth cleanup left unexpected private evidence") from error
        for signum, handler in old_handlers.items():
            signal.signal(signum, handler)
    if interrupted:
        return 128 + interrupted[0]
    return result


def _cloud_init_status_state(return_code: int, stdout: bytes) -> str:
    """Classify the bounded machine-readable status without exposing its contents."""
    return CLOUD_INIT_STATUS_POLICY.classify_status(return_code, stdout)


def _ssh_failure_label(stderr: bytes, returncode: int, *, timed_out: bool = False) -> str:
    """Reduce bounded, untrusted OpenSSH output to a fixed diagnostic vocabulary."""
    text = stderr.decode("utf-8", "ignore").lower()
    if "host key verification failed" in text or "remote host identification has changed" in text:
        return "SSH_HOST_KEY_REJECTED"
    if "permission denied" in text and "publickey" in text:
        return "SSH_AUTH_REJECTED"
    if timed_out:
        return "SSH_CLIENT_ATTEMPT_TIMED_OUT"
    if "connection refused" in text:
        return "GUEST_SSH_SERVICE_UNAVAILABLE"
    if "connection timed out" in text or "operation timed out" in text:
        return "GUEST_SSH_SERVICE_UNRESPONSIVE"
    if returncode == 255:
        return "SSH_TRANSPORT_OR_HANDSHAKE_FAILED"
    return "GUEST_READINESS_COMMAND_FAILED"


def _open_qemu_readiness_pidfd(pid: int | None, expected_uid: int | None) -> int | None:
    if pid is None:
        return None
    if (type(pid) is not int or pid <= 1
            or (expected_uid is not None
                and (type(expected_uid) is not int or expected_uid <= 0))):
        raise Refused("QEMU readiness process identity is invalid")
    if not hasattr(os, "pidfd_open"):
        raise Refused("pidfd support is required to monitor QEMU readiness")
    try:
        pidfd = os.pidfd_open(pid, 0)
    except OSError as error:
        raise Refused("QEMU_PROCESS_EXITED_BEFORE_READINESS") from error
    try:
        if expected_uid is None:
            _check_qemu_readiness_pidfd(pidfd)
            return pidfd
        executable = os.readlink(f"/proc/{pid}/exe")
        status = pathlib.Path(f"/proc/{pid}/status").read_text(encoding="ascii")
    except OSError as error:
        os.close(pidfd)
        raise Refused("QEMU_PROCESS_EXITED_BEFORE_READINESS") from error
    except BaseException:
        os.close(pidfd)
        raise
    try:
        uid_line = next((line for line in status.splitlines() if line.startswith("Uid:")), "")
        values = uid_line.split()
        if (len(values) != 5 or values[1] != str(expected_uid)
                or os.path.realpath(executable) != "/usr/bin/qemu-system-x86_64"):
            raise Refused("QEMU_IDENTITY_MISMATCH_BEFORE_READINESS")
        _check_qemu_readiness_pidfd(pidfd)
        return pidfd
    except BaseException:
        os.close(pidfd)
        raise


def _check_qemu_readiness_pidfd(pidfd: int | None) -> None:
    if pidfd is None:
        return
    poller = select.poll()
    poller.register(pidfd, select.POLLIN | select.POLLHUP | select.POLLERR)
    if poller.poll(0):
        raise Refused("QEMU_PROCESS_EXITED_BEFORE_READINESS")


def _readiness_progress(started: float, phase: str, attempts: int, last: str,
                        last_report: list[float]) -> None:
    now = time.monotonic()
    if now - last_report[0] < 15.0:
        return
    elapsed = max(0, int(now - started))
    STAGE_REPORTING.StageTimer().progress(
        Stage.GUEST_READINESS_SSH, elapsed_ms=elapsed * 1000,
        phase=phase, attempts=attempts, last=last)
    last_report[0] = now


def _guest_ssh_with_options(command: str, guest_ssh_options: dict | None = None, **kwargs):
    options = {} if guest_ssh_options is None else dict(guest_ssh_options)
    options.update(kwargs)
    return _guest_ssh(command, **options)


def _wait_for_guest_provisioning(*, deadline: float | None = None,
                                 guest_ssh_options: dict | None = None,
                                 qemu_check=None, progress=None) -> int:
    """Wait for clean cloud-init completion under the caller's one startup deadline."""
    started = time.monotonic()
    deadline = started + SSH_READY_TIMEOUT if deadline is None else deadline
    attempts = 0
    last_failure = "SSH_FORWARD_NOT_LISTENING"
    while True:
        if qemu_check is not None:
            qemu_check()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            result = _guest_ssh_with_options(
                CLOUD_INIT_STATUS_COMMAND, guest_ssh_options,
                timeout=min(15.0, remaining), capture_limit=GUEST_COMPAT_MAX_OUTPUT,
                capture_stderr_limit=8192)
            attempts += 1
        except GuestSSHTimeout as error:
            attempts += 1
            last_failure = _ssh_failure_label(error.stderr, -signal.SIGKILL, timed_out=True)
            if progress is not None:
                progress("cloud-init", attempts, last_failure)
            time.sleep(min(2.0, max(0.0, deadline - time.monotonic())))
            continue
        except (OSError, subprocess.SubprocessError) as error:
            attempts += 1
            last_failure = "SSH_TRANSPORT_OR_HANDSHAKE_FAILED"
            if progress is not None:
                progress("cloud-init", attempts, last_failure)
            result = None
        if result is not None:
            if not isinstance(result, tuple) or len(result) not in (2, 3):
                raise Refused("cloud-init status response is inconclusive")
            return_code, stdout = result[:2]
            stderr = result[2] if len(result) == 3 else b""
            if type(return_code) is int and return_code == 255:
                last_failure = _ssh_failure_label(stderr, return_code)
                if last_failure in ("SSH_HOST_KEY_REJECTED", "SSH_AUTH_REJECTED"):
                    raise Refused(last_failure)
                state = "TRANSPORT"
            else:
                state = _cloud_init_status_state(return_code, stdout)
            if state == "ERROR":
                raise Refused("cloud-init reported unsuccessful or degraded completion")
            if state == "INCONCLUSIVE":
                raise Refused("cloud-init status is inconclusive; provisioning is not established")
            if state == "RUNNING":
                last_failure = "CLOUD_INIT_RUNNING"
            if state == "DONE":
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                try:
                    marker_result = _guest_ssh_with_options(
                        GUEST_PROVISIONED_COMMAND, guest_ssh_options,
                        timeout=min(15.0, remaining), capture_stderr_limit=8192)
                    if type(marker_result) is int:
                        marker_status, marker_stderr = marker_result, b""
                    else:
                        marker_status, marker_stderr = marker_result
                except GuestSSHTimeout as error:
                    marker_status, marker_stderr = 255, error.stderr
                except (OSError, subprocess.SubprocessError):
                    marker_status, marker_stderr = 255, b""
                if marker_status == 0:
                    elapsed = time.monotonic() - started
                    if time.monotonic() < deadline:
                        return max(0, int(elapsed * 1000))
                    break
                if marker_status != 255:
                    raise Refused("guest provisioning completion marker is missing or unsafe")
                last_failure = _ssh_failure_label(marker_stderr, marker_status)
                if last_failure in ("SSH_HOST_KEY_REJECTED", "SSH_AUTH_REJECTED"):
                    raise Refused(last_failure)

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        if progress is not None:
            progress("cloud-init", attempts, last_failure)
        time.sleep(min(2.0, remaining))
    raise Refused(f"GUEST_READINESS_DEADLINE_EXPIRED phase=cloud-init last={last_failure} "
                  f"attempts={attempts}")


def _ensure_guest_ready(*, qemu_pid: int | None = None,
                        qemu_pidfd: int | None = None,
                        expected_qemu_uid: int | None = None,
                        guest_ssh_options: dict | None = None,
                        workspace_path: str | None = None,
                        verify_workspace_mount: bool = False,
                        timeout_seconds: float | None = None) -> None:
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "system_parent_session_contract", pathlib.Path(__file__).with_name("parent-session-contract.py"))
    if spec is None or spec.loader is None:
        raise Refused("protected parent session contract is unavailable")
    contract = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(contract)
    workspace_path = contract.SYSTEM_WORKSPACE if workspace_path is None else workspace_path
    timeout_seconds = SSH_READY_TIMEOUT if timeout_seconds is None else timeout_seconds
    if (type(timeout_seconds) not in (int, float)
            or not 0 < timeout_seconds <= SSH_READY_TIMEOUT):
        raise Refused("guest readiness deadline is outside its existing fixed bound")
    if qemu_pidfd is not None:
        if qemu_pid is not None or type(qemu_pidfd) is not int or qemu_pidfd < 0:
            raise Refused("guest readiness pidfd input is invalid")
        try:
            if os.readlink(f"/proc/self/fd/{qemu_pidfd}") != "anon_inode:[pidfd]":
                raise Refused("guest readiness descriptor is not a pidfd")
        except OSError as error:
            raise Refused("guest readiness pidfd is unavailable") from error
    started = time.monotonic()
    deadline = started + timeout_seconds
    last_report = [started]
    attempts = 0
    last_failure = "SSH_FORWARD_NOT_LISTENING"
    external_pidfd = qemu_pidfd is not None
    pidfd = (qemu_pidfd if external_pidfd
             else _open_qemu_readiness_pidfd(qemu_pid, expected_qemu_uid))

    def check_qemu() -> None:
        _check_qemu_readiness_pidfd(pidfd)

    def progress(phase: str, count: int, last: str) -> None:
        _readiness_progress(started, phase, count, last, last_report)

    try:
        with StageTimer().timed_stage(Stage.GUEST_READINESS_SSH):
            cloud_init_ready_wait_ms = _wait_for_guest_provisioning(
                deadline=deadline, guest_ssh_options=guest_ssh_options,
                qemu_check=check_qemu, progress=progress)
            check_qemu()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise Refused("GUEST_READINESS_DEADLINE_EXPIRED phase=compatibility "
                              "last=SSH_CLIENT_ATTEMPT_TIMED_OUT attempts=0")
            _check_guest_compatibility(cloud_init_ready_wait_ms=cloud_init_ready_wait_ms,
                                       workspace_path=workspace_path,
                                       guest_ssh_options=guest_ssh_options,
                                       timeout=min(20.0, remaining))
            command = contract.readiness_checks(workspace_path=workspace_path)
            while time.monotonic() < deadline:
                check_qemu()
                remaining = deadline - time.monotonic()
                try:
                    result = _guest_ssh_with_options(
                        command, guest_ssh_options, timeout=min(15.0, remaining),
                        capture_stderr_limit=8192)
                    if type(result) is int:
                        return_code, stderr = result, b""
                    else:
                        return_code, stderr = result
                except GuestSSHTimeout as error:
                    attempts += 1
                    last_failure = _ssh_failure_label(error.stderr, -signal.SIGKILL, timed_out=True)
                    progress("session-contract", attempts, last_failure)
                    time.sleep(min(2.0, max(0.0, deadline - time.monotonic())))
                    continue
                except (OSError, subprocess.SubprocessError):
                    attempts += 1
                    last_failure = "SSH_TRANSPORT_OR_HANDSHAKE_FAILED"
                    progress("session-contract", attempts, last_failure)
                    time.sleep(min(2.0, max(0.0, deadline - time.monotonic())))
                    continue
                attempts += 1
                if return_code == 0:
                    check_qemu()
                    if verify_workspace_mount and workspace_path == contract.SYSTEM_WORKSPACE:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            break
                        _guest_workspace_mount(
                            guest_ssh_options=guest_ssh_options,
                            timeout=min(20.0, remaining))
                    return
                last_failure = _ssh_failure_label(stderr, return_code)
                if last_failure in ("SSH_HOST_KEY_REJECTED", "SSH_AUTH_REJECTED"):
                    raise Refused(last_failure)
                progress("session-contract", attempts, last_failure)
                time.sleep(min(2.0, max(0.0, deadline - time.monotonic())))
            raise Refused(f"GUEST_READINESS_DEADLINE_EXPIRED phase=session-contract "
                          f"last={last_failure} attempts={attempts}")
    finally:
        if pidfd is not None and not external_pidfd:
            os.close(pidfd)


def _guest_compatibility_module():
    path = pathlib.Path(__file__).with_name("guest-compatibility.py")
    spec = importlib.util.spec_from_file_location("system_guest_compatibility", path)
    if spec is None or spec.loader is None:
        raise Refused("fixed guest compatibility checker is unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _check_guest_compatibility(*, cloud_init_ready_wait_ms: int | None = None,
                               workspace_path: str | None = None,
                               guest_ssh_options: dict | None = None,
                               timeout: float = 20) -> None:
    checker = _guest_compatibility_module()
    workspace_path = checker.SYSTEM_WORKSPACE if workspace_path is None else workspace_path
    command = checker.build_inspection_command(workspace_path)
    try:
        result = _guest_ssh_with_options(
            command, guest_ssh_options, timeout=timeout,
            capture_limit=GUEST_COMPAT_MAX_OUTPUT)
    except (OSError, subprocess.SubprocessError, Refused):
        print("Guest compatibility: INCONCLUSIVE (fixed inspection failed)", file=sys.stderr)
        raise Refused("guest compatibility is inconclusive; normal VM use is blocked")
    if not isinstance(result, tuple) or len(result) != 2 or result[0] != 0:
        print("Guest compatibility: INCONCLUSIVE (fixed inspection unavailable)", file=sys.stderr)
        raise Refused("guest compatibility is inconclusive; normal VM use is blocked")
    expected = (checker.expected_inventory() if workspace_path == checker.SYSTEM_WORKSPACE
                else checker.expected_inventory(workspace_path))
    status, diagnostics = checker.classify_inventory(result[1], expected)
    print(f"Guest compatibility: {status}" +
          (" (" + ", ".join(diagnostics[:16]) + ")" if diagnostics else ""),
          file=sys.stderr if status != "MATCH" else sys.stdout)
    if status != "MATCH":
        try:
            evidence = checker.format_failure_evidence(
                result[1], expected, cloud_init_ready_wait_ms=cloud_init_ready_wait_ms,
                workspace_path=workspace_path)
            if (not isinstance(evidence, str)
                    or not evidence.startswith("Guest compatibility evidence:")
                    or len(evidence.encode("utf-8")) > 1024):
                raise ValueError("compatibility evidence is outside its fixed output contract")
        except Exception:
            evidence = "Guest compatibility evidence: unavailable (diagnostic-error)"
        print(evidence, file=sys.stderr)
        raise Refused("guest compatibility is not established; normal VM use is blocked")


def _workspace_policy():
    path = pathlib.Path(__file__).with_name("system-vm-workspace.py")
    spec = importlib.util.spec_from_file_location("system_vm_workspace_owner", path)
    if spec is None or spec.loader is None:
        raise Refused("fixed workspace assignment helper is unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _guest_workspace_mount(*, guest_ssh_options: dict | None = None,
                           timeout: float = 20) -> None:
    command = (
        "set -eu; test ! -L /workspace; mountpoint -q /workspace; "
        "test \"$(findmnt -n -o FSTYPE --target /workspace)\" = virtiofs; "
        "test \"$(findmnt -n -o SOURCE --target /workspace)\" = workspace; "
        "test -w /workspace")
    if _guest_ssh_with_options(command, guest_ssh_options, timeout=timeout) != 0:
        raise Refused("guest did not mount the approved host directory at /workspace")


def _read_probe(path: pathlib.Path, uid: int) -> tuple[os.stat_result, bytes]:
    info = os.lstat(path)
    if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
        raise Refused("workspace read/write probe has unsafe file metadata")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        opened = os.fstat(fd)
        if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
            raise Refused("workspace probe changed while opening")
        value = os.read(fd, 257)
    finally:
        os.close(fd)
    return info, value


def _remove_probe(path: pathlib.Path, identity: tuple[int, int], uid: int, expected: bytes) -> None:
    try:
        info, value = _read_probe(path, uid)
    except FileNotFoundError:
        return
    if ((info.st_dev, info.st_ino) != identity or value != expected):
        raise Refused("workspace probe changed; preserving unexpected evidence")
    os.unlink(path)


def _probe_workspace() -> None:
    policy = _workspace_policy()
    workspace = policy.read_assignment(policy.ASSIGNMENT, uid=os.getuid())
    policy.verify_identity(workspace)
    nonce = secrets.token_hex(16)
    host_path = workspace.path / f".lm-vm-probe-{nonce}"
    guest_path = workspace.path / f".lm-vm-probe-{nonce}.guest"
    payload = (nonce + "\n").encode("ascii")
    fd = os.open(host_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.write(fd, payload)
        os.fsync(fd)
        host_info = os.fstat(fd)
    finally:
        os.close(fd)
    guest_info = None
    try:
        command = (f"test \"$(cat /workspace/.lm-vm-probe-{nonce})\" = {nonce} && "
                   f"umask 077 && printf '%s\\n' {nonce} > /workspace/.lm-vm-probe-{nonce}.guest")
        if _guest_ssh(command, timeout=20) != 0:
            raise Refused("workspace host-to-guest read or guest-to-host write probe failed")
        if _read_probe(host_path, workspace.uid)[1] != payload:
            raise Refused("guest read of host workspace probe did not match its nonce")
        guest_info, guest_payload = _read_probe(guest_path, workspace.uid)
        if guest_payload != payload:
            raise Refused("guest write to host workspace did not preserve its nonce")
    finally:
        _remove_probe(host_path, (host_info.st_dev, host_info.st_ino), workspace.uid, payload)
        if guest_info is not None:
            _remove_probe(guest_path, (guest_info.st_dev, guest_info.st_ino), workspace.uid, payload)


def _qemu_guest_ready(qemu_pid: int | None = None) -> None:
    _proxy_ready()
    vm_uid = pwd.getpwnam(SERVICE_USER).pw_uid
    _ensure_guest_ready(qemu_pid=qemu_pid, expected_qemu_uid=vm_uid,
                        workspace_path="/workspace", verify_workspace_mount=True)


def _system_unit_active() -> bool:
    result = subprocess.run(["/usr/bin/systemctl", "show", "--property=ActiveState",
                             "--value", "little-mester-vm.service"],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True, check=False)
    return result.returncode == 0 and result.stdout.strip() == "active"


def stop_systemd_units(units: tuple[str, ...], *, privileged: bool = False,
                       timeout: float = 60) -> int:
    """Stop one complete fixed VM dependency set in a single systemd job transaction.

    Stopping only the VM asks systemd to propagate PartOf=/BindsTo= stop jobs,
    but the caller's synchronous job may complete before those dependent jobs.
    Naming every service makes their jobs explicit members of the waited-for
    transaction; the postcondition check fails closed if any service is live or
    still transitioning when systemctl returns.
    """
    if type(units) is not tuple or any(type(unit) is not str for unit in units):
        raise Refused("systemd shutdown unit set is not a fixed VM dependency graph")
    if units == SYSTEM_UNITS:
        pass
    elif (len(units) == 4
          and re.fullmatch(r"little-mester-vm-profile-[0-9a-f]{12}\.service", units[0])
          and units[1:] == (
              units[0].removesuffix(".service") + "-proxy.service",
              units[0].removesuffix(".service") + "-workspace.service",
              units[0].removesuffix(".service") + "-metrics.service")):
        pass
    else:
        raise Refused("systemd shutdown unit set is not a fixed VM dependency graph")
    if (type(privileged) is not bool or type(timeout) not in (int, float)
            or not 0 < timeout <= 120):
        raise Refused("systemd shutdown bounds are invalid")

    initial = {unit: _systemd_unit_shutdown_state(unit) for unit in units}
    absent = [state["LoadState"] == "not-found"
              and state["ActiveState"] == "inactive"
              and state["MainPID"] == "0" and state["ControlGroup"] == ""
              for state in initial.values()]
    if all(absent):
        _require_no_unit_jobs(units)
        repeated = {unit: _systemd_unit_shutdown_state(unit) for unit in units}
        if not all(state["LoadState"] == "not-found"
                   and state["ActiveState"] == "inactive"
                   and state["MainPID"] == "0" and state["ControlGroup"] == ""
                   for state in repeated.values()):
            raise Refused("VM service appeared during confirmed-absence shutdown")
        _require_no_unit_jobs(units)
        return 0
    if any(absent):
        raise Refused("VM shutdown found a partial or changing unit graph")
    for unit, state in initial.items():
        if (state["LoadState"] != "loaded"
                or state["ActiveState"] not in (
                    "active", "activating", "deactivating", "reloading", "inactive", "failed")
                or re.fullmatch(r"(?:0|[1-9][0-9]*)", state["MainPID"]) is None):
            raise Refused(f"VM service state is unsafe or ambiguous before shutdown: {unit}")
    _require_no_unit_jobs(units)
    deadline = time.monotonic() + timeout
    prefix = ["/usr/bin/sudo", "-n"] if privileged else []
    try:
        result = subprocess.run(
            [*prefix, "/usr/bin/systemctl", "stop", *units],
            stdin=subprocess.DEVNULL, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as error:
        raise Refused("systemd did not complete the full VM stop transaction") from error
    for unit in units:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise Refused("systemd shutdown postconditions exceeded the fixed stop deadline")
        state = _systemd_unit_shutdown_state(unit, timeout=min(5, remaining))
        if (state["LoadState"] != "loaded"
                or state["ActiveState"] not in ("inactive", "failed")
                or state["MainPID"] != "0"):
            raise Refused(f"systemd stop transaction did not stop all VM services: {unit}")
    return result.returncode


def _systemd_unit_shutdown_state(unit: str, *, timeout: float = 10) -> dict[str, str]:
    result = subprocess.run(
        ["/usr/bin/systemctl", "show", "--no-pager", "--property=LoadState",
         "--property=ActiveState", "--property=MainPID", "--property=ControlGroup", unit],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True, timeout=timeout, check=False)
    if result.returncode:
        raise Refused(f"could not verify VM service state: {unit}")
    values: dict[str, str] = {}
    for line in result.stdout.splitlines():
        key, separator, value = line.partition("=")
        if not separator or key in values:
            raise Refused(f"systemd returned malformed VM service state: {unit}")
        values[key] = value
    if set(values) != {"LoadState", "ActiveState", "MainPID", "ControlGroup"}:
        raise Refused(f"systemd returned incomplete VM service state: {unit}")
    return values


def _require_no_unit_jobs(units: tuple[str, ...]) -> None:
    result = subprocess.run(
        ["/usr/bin/systemctl", "list-jobs", "--no-legend", "--no-pager"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True, timeout=10, check=False)
    if result.returncode:
        raise Refused("could not verify VM service jobs before shutdown")
    if any(any(unit in line.split() for unit in units) for line in result.stdout.splitlines()):
        raise Refused("VM shutdown is blocked by a pending systemd job")


def _fixed_exec_locked(action: str) -> int:
    commands = {
        "up": ["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "start", "little-mester-vm.service"],
        "status": ["/usr/bin/systemctl", "show", "--property=ActiveState", "--property=MainPID",
                   "--value", "little-mester-vm.service"],
        "ssh": None,
        "auth": None,
        "tui": None,
    }
    if action not in commands:
        if action == "down":
            with StageTimer(stream=sys.stderr).timed_stage(Stage.CLEAN_VM_SHUTDOWN):
                return stop_systemd_units(SYSTEM_UNITS, privileged=True)
        raise Refused("unsupported fixed VM operation")
    if action == "ssh":
        if not _system_unit_active():
            raise Refused("fixed VM service is not active after compatibility-gated startup")
        return _guest_ssh("/bin/bash -l", tty=True, timeout=24 * 3600)
    if action == "auth":
        if not _system_unit_active():
            raise Refused("fixed VM service is not active after compatibility-gated startup")
        return _browser_auth()
    if action == "tui":
        if not _system_unit_active():
            raise Refused("fixed VM service is not active after compatibility-gated startup")
        return _guest_ssh("/usr/local/bin/lm-opencode", tty=True, timeout=24 * 3600)
    if action == "up":
        policy = _workspace_policy()
        try:
            policy.verify_host_assignment(os.getuid())
        except policy.Refused as error:
            raise Refused(f"host workspace preflight failed before VM lifecycle: {error}; "
                          "configure it with ./lab vm up --dir PATH") from error
    if action == "status":
        result = subprocess.run(commands[action], stdin=subprocess.DEVNULL, check=False)
        if result.returncode == 0:
            policy = _workspace_policy()
            try:
                workspace = policy.read_assignment(policy.ASSIGNMENT, uid=os.getuid())
                print(f"Workspace: {workspace.path} -> /workspace")
            except policy.Refused:
                print("Workspace: not assigned")
        return result.returncode
    result = subprocess.run(commands[action], stdin=subprocess.DEVNULL, check=False)
    if action == "up" and result.returncode == 0:
        # ExecStartPost verifies the guest mount inside QEMU's sandbox. The
        # host-side probe runs as the owner, not as the isolated QEMU identity.
        _probe_workspace()
    return result.returncode


def _fixed_exec(action: str) -> int:
    """Serialize supported owner routes with protected code update/rollback."""
    if action == "status":
        # Host-only status remains available while maintenance blocks use.
        return _fixed_exec_locked(action)
    _require_fixed_file(CODE_UPDATE_LOCK, uid=0, mode=0o660, group=CONTROL_GROUP)
    try:
        marker_info = os.lstat(CODE_UPDATE_MARKER)
    except FileNotFoundError:
        marker_info = None
    if marker_info is not None:
        raise Refused("protected code update/rollback is incomplete; fixed VM routes are blocked")
    fd = os.open(CODE_UPDATE_LOCK, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o660
                or info.st_gid != grp.getgrnam(CONTROL_GROUP).gr_gid):
            raise Refused("fixed code-update lock identity is unsafe")
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise Refused("fixed VM operation is blocked by an active code update/rollback") from error
        # Recheck after lock acquisition so a marker cannot be raced by a route.
        if CODE_UPDATE_MARKER.exists() or CODE_UPDATE_MARKER.is_symlink():
            raise Refused("protected code update/rollback is incomplete; fixed VM routes are blocked")
        return _fixed_exec_locked(action)
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _provision() -> None:
    """Create a new, distinct root-provisioned disk and cloud-init seed once."""
    if os.geteuid() != 0:
        raise Refused("fixed system VM provisioning is root-only")
    if DISK.exists() or DISK.is_symlink() or SEED.exists() or SEED.is_symlink():
        raise Refused("preserving pre-existing fixed system VM disk or seed")
    try:
        service = pwd.getpwnam(SERVICE_USER)
        control_gid = grp.getgrnam(CONTROL_GROUP).gr_gid
        service_gid = grp.getgrnam(SERVICE_USER).gr_gid
    except KeyError as error:
        raise Refused("fixed service/control identity is not installed") from error
    config_info = os.lstat(CONFIG)
    state_info = os.lstat(STATE)
    if (not stat.S_ISDIR(config_info.st_mode) or stat.S_ISLNK(config_info.st_mode)
            or config_info.st_uid != 0 or config_info.st_gid != control_gid
            or stat.S_IMODE(config_info.st_mode) != 0o750
            or not stat.S_ISDIR(state_info.st_mode) or stat.S_ISLNK(state_info.st_mode)
            or state_info.st_uid != 0 or state_info.st_gid != service_gid
            or stat.S_IMODE(state_info.st_mode) != STATE_DIRECTORY_MODE):
        raise Refused("fixed system VM config/state ancestry is not root-controlled")
    artifacts = (STATE / IMAGE_NAME, STATE / "base-image.qcow2", STATE / DISK_PART,
                 STATE / "seed.iso.part", STATE / "user-data", STATE / "meta-data",
                 CONFIG / "control_ed25519", CONFIG / "control_ed25519.pub",
                 HOST_KEY, pathlib.Path(str(HOST_KEY) + ".pub"), KNOWN_HOSTS)
    if any(path.exists() or path.is_symlink() for path in artifacts):
        raise Refused("preserving pre-existing system VM provisioning artifact")
    if not shutil.which("/usr/bin/curl") or not shutil.which("/usr/bin/qemu-img"):
        raise Refused("fixed curl and qemu-img host tools are required")
    # Provisioning is one-shot and creates only this fixed fresh disk/seed.
    _create_seed_and_disk(service_uid=service.pw_uid, control_gid=control_gid,
                          service_gid=service_gid)


def _create_seed_and_disk(*, service_uid: int, control_gid: int, service_gid: int) -> None:
    """Pinned image and fixed protected cloud-init/session seed creation."""
    # This is intentionally explicit and one-shot; partial evidence is retained.
    base = STATE / IMAGE_NAME
    digest = hashlib.sha256()
    with open(base, "xb") as output:
        os.chmod(base, 0o600)
        result = subprocess.run(["/usr/bin/curl", "-q", "--fail", "--location", "--silent",
                                 "--show-error", "--max-time", "300", "--retry", "2", IMAGE_URL],
                                stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL,
                                timeout=310, check=False)
        output.flush()
        os.fsync(output.fileno())
    if result.returncode:
        raise Refused("pinned base image download failed; partial evidence retained")
    with open(base, "rb") as source:
        while block := source.read(1024 * 1024):
            digest.update(block)
    if digest.hexdigest() != IMAGE_SHA256:
        raise Refused("pinned base image checksum mismatch; evidence retained")
    # Build one fresh, flattened qcow2 (no backing file or old-disk path).
    os.link(base, STATE / "base-image.qcow2", follow_symlinks=False)
    os.unlink(base)
    os.chown(STATE / "base-image.qcow2", 0, 0, follow_symlinks=False)
    result = subprocess.run(["/usr/bin/qemu-img", "convert", "-f", "qcow2", "-O", "qcow2",
                            str(STATE / "base-image.qcow2"), str(STATE / DISK_PART)],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=900, check=False)
    if result.returncode:
        raise Refused("pinned base image conversion failed; evidence retained")
    result = subprocess.run(["/usr/bin/qemu-img", "resize", "-f", "qcow2",
                            str(STATE / DISK_PART), "64G"], stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=60, check=False)
    if result.returncode:
        raise Refused("initial fixed disk sizing failed; evidence retained")
    info_result = subprocess.run(["/usr/bin/qemu-img", "info", "--output=json", "-f", "qcow2",
                                  str(STATE / DISK_PART)], stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                 timeout=30, check=False)
    if info_result.returncode:
        raise Refused("qemu-img could not verify the fresh system disk; evidence retained")
    try:
        info = json.loads(info_result.stdout)
        provision_path = pathlib.Path(__file__).with_name("parent-provision.py")
        spec = importlib.util.spec_from_file_location("system_parent_provision", provision_path)
        if spec is None or spec.loader is None:
            raise ValueError("shared qcow2 validator is unavailable")
        provision = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(provision)
        provision.validate_qcow2_info(info, 64 * 1024**3)
    except (UnicodeError, json.JSONDecodeError, ValueError, RuntimeError, OSError) as error:
        raise Refused("fresh system disk failed explicit qcow2/no-backing validation") from error
    os.chmod(STATE / DISK_PART, 0o600)
    os.chown(STATE / DISK_PART, service_uid, service_gid, follow_symlinks=False)
    # Seed generation uses the canonical parent cloud-init/session contract.
    _write_protected_seed(control_gid, service_uid, service_gid)


def _write_protected_seed(control_gid: int, service_uid: int, service_gid: int) -> None:
    """Write common disk-workspace bootstrap plus protected session assets."""
    contract_path = pathlib.Path(__file__).with_name("parent-session-contract.py")
    spec = importlib.util.spec_from_file_location("system_parent_session_contract", contract_path)
    if spec is None or spec.loader is None:
        raise Refused("protected parent session contract is unavailable")
    contract = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(contract)
    bootstrap_path = pathlib.Path(__file__).with_name("guest-bootstrap.py")
    bootstrap_spec = importlib.util.spec_from_file_location("system_guest_bootstrap", bootstrap_path)
    if bootstrap_spec is None or bootstrap_spec.loader is None:
        raise Refused("shared guest bootstrap generator is unavailable")
    bootstrap = importlib.util.module_from_spec(bootstrap_spec)
    bootstrap_spec.loader.exec_module(bootstrap)
    for name in ("control_ed25519", "ssh_host_ed25519_key"):
        if (CONFIG / name).exists() or (CONFIG / name).is_symlink():
            raise Refused("preserving pre-existing system VM SSH identity evidence")
    ssh_keygen = "/usr/bin/ssh-keygen"
    for stem in ("control_ed25519", "ssh_host_ed25519_key"):
        result = subprocess.run([ssh_keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(CONFIG / stem)],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=20, check=False)
        if result.returncode:
            raise Refused("fixed system VM SSH identity generation failed; evidence retained")
    control_public = (CONFIG / "control_ed25519.pub").read_text(encoding="ascii").strip()
    host_private = (HOST_KEY).read_text(encoding="ascii")
    host_public = pathlib.Path(str(HOST_KEY) + ".pub").read_text(encoding="ascii").strip()
    user_data = bootstrap.build_foundation(
        name="little-mester-system-vm", uid=1000, ssh_key=control_public,
        workspace="virtiofs", helper="/usr/local/libexec/lm-guest-user-dirs.py")
    contract.add_protected_session(user_data, host_private=host_private,
                                   host_public=host_public,
                                   control_public=control_public,
                                   workspace_path=contract.SYSTEM_WORKSPACE)
    user_data_path = STATE / "user-data"
    metadata_path = STATE / "meta-data"
    iso_part = STATE / "seed.iso.part"
    for path in (user_data_path, metadata_path, iso_part, SEED):
        if path.exists() or path.is_symlink():
            raise Refused("preserving pre-existing system VM cloud-init seed evidence")
    user_data_path.write_bytes(b"#cloud-config\n" + json.dumps(user_data, separators=(",", ":")).encode() + b"\n")
    metadata_path.write_text("instance-id: little-mester-system-vm\nlocal-hostname: little-mester-system-vm\n",
                             encoding="ascii")
    os.chmod(user_data_path, 0o600)
    os.chmod(metadata_path, 0o600)
    iso = "/usr/bin/genisoimage"
    result = subprocess.run([iso, "-quiet", "-rock", "-joliet", "-output", str(iso_part),
                             "-V", "cidata", str(user_data_path), str(metadata_path)],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=60, check=False)
    if result.returncode:
        raise Refused("fixed protected cloud-init ISO creation failed; evidence retained")
    os.chmod(iso_part, 0o640)
    os.chown(iso_part, 0, service_gid, follow_symlinks=False)
    os.link(iso_part, SEED, follow_symlinks=False)
    os.chmod(CONFIG / "control_ed25519", 0o640)
    os.chown(CONFIG / "control_ed25519", 0, control_gid, follow_symlinks=False)
    os.chmod(CONFIG / "control_ed25519.pub", 0o644)
    os.chmod(HOST_KEY, 0o600)
    os.chmod(pathlib.Path(str(HOST_KEY) + ".pub"), 0o644)
    # The strict host key is pinned from the root-generated SSH host key, not TOFU.
    known = f"[127.0.0.1]:{SSH_PORT} {host_public}\n"
    KNOWN_HOSTS.write_text(known, encoding="ascii")
    os.chmod(KNOWN_HOSTS, 0o644)
    os.chown(STATE / DISK_PART, service_uid, service_gid, follow_symlinks=False)
    os.link(STATE / DISK_PART, DISK, follow_symlinks=False)
    os.chmod(DISK, 0o600)
    # Keep the imported seed and disk as the complete, fixed VM state only.
    for path in (STATE / "base-image.qcow2", STATE / "disk.qcow2.part", STATE / "seed.iso.part",
                 user_data_path, metadata_path):
        path.unlink()
    directory_fd = os.open(STATE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="action", required=True)
    qmp = sub.add_parser("qmp-stop")
    qmp.add_argument("pid", type=int)
    sub.add_parser("proxy-ready")
    sub.add_parser("metrics-ready")
    sub.add_parser("check")
    sub.add_parser("guest-ready")
    sub.add_parser("provision")
    locked = sub.add_parser("locked-service")
    locked.add_argument("role", choices=("qemu", "proxy", "workspace", "metrics"))
    locked.add_argument("--owner")
    owner = sub.add_parser("owner")
    owner.add_argument("operation", choices=("up", "down", "status", "ssh", "auth", "tui"))
    args = parser.parse_args()
    try:
        if args.action == "qmp-stop":
            qmp_powerdown_and_wait(args.pid)
            return 0
        if args.action == "proxy-ready":
            _proxy_ready()
            return 0
        if args.action == "metrics-ready":
            metrics_ready()
            return 0
        if args.action == "check":
            _argv, descriptors = prepare_qemu_launch()
            for descriptor in descriptors:
                os.close(descriptor)
            return 0
        if args.action == "guest-ready":
            _qemu_guest_ready()
            return 0
        if args.action == "provision":
            _provision()
            return 0
        if args.action == "locked-service":
            _locked_service_exec(args.role, args.owner)
            return 0 if args.role == "workspace" else 2
        if args.action == "owner":
            return _fixed_exec(args.operation)
    except (OSError, Refused, subprocess.SubprocessError, ValueError) as error:
        print(f"REFUSED: {error}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

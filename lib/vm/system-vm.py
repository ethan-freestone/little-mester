#!/usr/bin/env python3
"""Shared named-profile QEMU launch, readiness, and guest-SSH policy.

This module is loaded only from the profile's exact pinned runtime. Service
dispatch, persistent state selection, and systemd lifecycle ownership belong
to the signed profile-control helper and generated per-profile units.
"""

from __future__ import annotations

import ctypes
import errno
import fcntl
import grp
import importlib.util
import os
import pathlib
import pwd
import re
import secrets
import select
import selectors
import shlex
import socket
import stat
import signal
import subprocess
import sys
import time


# Selected profile runtimes are immutable; do not create bytecode beside them.
if __name__ == "__main__":
    sys.dont_write_bytecode = True


INSTANCE_POLICY_PATH = pathlib.Path(__file__).with_name("vm-instance.py")
INSTANCE_POLICY_SPEC = importlib.util.spec_from_file_location(
    "system_vm_instance_policy", INSTANCE_POLICY_PATH)
if INSTANCE_POLICY_SPEC is None or INSTANCE_POLICY_SPEC.loader is None:
    raise RuntimeError("profile VM instance descriptor is unavailable")
INSTANCE_POLICY = importlib.util.module_from_spec(INSTANCE_POLICY_SPEC)
sys.modules[INSTANCE_POLICY_SPEC.name] = INSTANCE_POLICY
INSTANCE_POLICY_SPEC.loader.exec_module(INSTANCE_POLICY)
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

KVM_GROUP = "kvm"
PR_SET_NO_NEW_PRIVS = 38
NNP_REQUIRED_ROLES = frozenset({"qemu", "proxy", "metrics"})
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


def _validate_runtime_directory(path: pathlib.Path, *, service_uid: int) -> None:
    try:
        info = os.lstat(path)
    except (KeyError, OSError) as error:
        raise Refused("private QMP RuntimeDirectory is unavailable") from error
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != service_uid or stat.S_IMODE(info.st_mode) != 0o700):
        raise Refused("profile QMP RuntimeDirectory must be private to its VM service identity")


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


def metrics_ready(instance, *, timeout_seconds: float = 10.0,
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
            raise Refused("root metrics inspection is restricted to the profile readiness helper")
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
                     access: int, require_group_access: bool = False) -> int:
    try:
        fd = os.open(path, access | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise Refused(_qemu_open_failure(path, access, error)) from error
    try:
        info = os.fstat(fd)
        access_mode = fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE
        opened_path = os.readlink(f"/proc/self/fd/{fd}")
        current = os.stat(path, follow_symlinks=False)
        group_access = gid == os.getegid() or gid in os.getgroups()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != uid or info.st_gid != gid
                or stat.S_IMODE(info.st_mode) != mode or access_mode != access
                or opened_path != str(path)
                or (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino)
                or (require_group_access and not group_access)):
            raise Refused(f"QEMU asset metadata, access, or path is unsafe: {path.name}")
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
            access=os.O_RDWR)
        opened.append(disk_fd)
        base_fd = _open_qemu_asset(
            instance.base_path, uid=0, gid=0, mode=0o444, access=os.O_RDONLY)
        opened.append(base_fd)
        seed_fd = _open_qemu_asset(
            instance.seed, uid=service.pw_uid, gid=service.pw_gid, mode=0o600,
            access=os.O_RDONLY)
        opened.append(seed_fd)

        overlay = provision.inspect_profile_overlay_fd(
            disk_fd, expected_base=str(instance.base_path),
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
                access=os.O_RDONLY)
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


def prepare_qemu_launch(instance, *, profile_artifacts: dict
                        ) -> tuple[list[str], tuple[int, ...]]:
    """Validate launch policy and open every QEMU asset as its VM identity."""
    if (getattr(instance, "kind", None) != "profile"
            or not isinstance(profile_artifacts, dict) or instance.base_path is None):
        raise Refused("QEMU launch requires a validated named profile and artifact pins")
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
    if getattr(instance, "workspace_mode", "host-assigned") != "guest-local":
        if getattr(instance, "workspace_path", None) is None:
            raise Refused("host-assigned profile workspace is not assigned")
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
                             if getattr(instance, "workspace_mode", "host-assigned") != "guest-local"
                             and instance.workspace_path is not None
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


def exec_qemu(instance, *, lock_fd: int, profile_artifacts: dict) -> None:
    """Drop to an instance's fixed VM identity, prepare by descriptor, exec."""
    if os.geteuid() != 0 or getattr(instance, "kind", None) != "profile":
        raise Refused("profile QEMU launch requires its signed root service boundary")
    _validate_code_lock_fd(lock_fd)
    try:
        service = pwd.getpwnam(instance.vm_user)
        kvm_gid = grp.getgrnam(KVM_GROUP).gr_gid
        supplementary = [kvm_gid]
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
    # Enforce the private QMP socket contract after dropping identity and
    # before this profile's QEMU creates sockets.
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


def _verify_workspace_share(instance) -> None:
    workspace_helper = pathlib.Path(__file__).with_name("system-vm-workspace.py")
    spec = importlib.util.spec_from_file_location("system_vm_workspace_policy", workspace_helper)
    if spec is None or spec.loader is None:
        raise Refused("profile workspace policy helper is unavailable")
    workspace = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = workspace
    spec.loader.exec_module(workspace)
    try:
        if getattr(instance, "kind", None) != "profile":
            raise Refused("workspace socket verification requires a named profile")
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


def exec_metrics(instance, *, lock_fd: int | None = None) -> None:
    """Run the host metrics server for one validated named profile."""
    if os.geteuid() != 0 or getattr(instance, "kind", None) != "profile":
        raise Refused("profile metrics launch requires its signed root service boundary")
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


def read_proxy_port(port: int) -> int:
    """Probe one profile's derived restricted-egress listener."""
    if type(port) is not int or not 1024 <= port <= 65535:
        raise Refused("restricted egress proxy port is outside its fixed unprivileged range")
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            pass
    except OSError as error:
        raise Refused("restricted egress proxy is not accepting connections") from error
    return port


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


def _read_guest_ssh_asset(path: pathlib.Path, *, expected_uid: int,
                          mode: int, limit: int) -> bytes:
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
                or info.st_uid != expected_uid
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


def _guest_ssh(command: str, *, tty: bool, timeout: float,
               capture_limit: int | None = None, capture_stderr_limit: int = 0,
                forward_stdin: bool = False,
                terminal_fd: int | None = None,
                cancellation_state: dict | None = None,
                on_exec_started=None,
                ssh_port: int, identity_file: pathlib.Path,
                known_hosts: pathlib.Path, expected_identity_uid: int,
                runtime_directory: pathlib.Path, expected_runtime_uid: int):
    if type(expected_identity_uid) is not int or expected_identity_uid <= 0:
        raise Refused("profile guest SSH identity owner is invalid")
    if type(expected_runtime_uid) is not int or expected_runtime_uid <= 0:
        raise Refused("profile guest SSH runtime owner is invalid")
    identity_mode = 0o600
    known_hosts_mode = 0o600
    identity = _read_guest_ssh_asset(identity_file, expected_uid=expected_identity_uid,
                                     mode=identity_mode, limit=16 * 1024)
    known = _read_guest_ssh_asset(known_hosts, expected_uid=expected_identity_uid,
                                  mode=known_hosts_mode, limit=4096)
    current_uid = os.getuid()
    runtime = pathlib.Path(runtime_directory)
    runtime_owner = expected_runtime_uid
    if current_uid != expected_identity_uid or current_uid != runtime_owner:
        raise Refused("profile guest SSH must run as the enrolled owner")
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
                              ssh_port: int,
                              identity_file: pathlib.Path,
                              known_hosts: pathlib.Path,
                              expected_identity_uid: int,
                              runtime_directory: pathlib.Path,
                              expected_runtime_uid: int) -> int:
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
                      timeout_seconds: int, ssh_port: int,
                      identity_file: pathlib.Path, known_hosts: pathlib.Path,
                      expected_identity_uid: int, runtime_directory: pathlib.Path,
                      expected_runtime_uid: int) -> int:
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


def _wait_for_guest_provisioning(*, deadline: float,
                                 guest_ssh_options: dict,
                                 qemu_check=None, progress=None) -> int:
    """Wait for clean cloud-init completion under the caller's one startup deadline."""
    started = time.monotonic()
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
                        guest_ssh_options: dict,
                        workspace_path: str,
                        include_metrics_plugin: bool | None = None,
                        verify_workspace_mount: bool = False,
                        timeout_seconds: float) -> None:
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "system_parent_session_contract", pathlib.Path(__file__).with_name("parent-session-contract.py"))
    if spec is None or spec.loader is None:
        raise Refused("protected parent session contract is unavailable")
    contract = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(contract)
    if (type(timeout_seconds) not in (int, float)
            or not 0 < timeout_seconds <= SSH_READY_TIMEOUT):
        raise Refused("guest readiness deadline is outside its existing fixed bound")
    if (not isinstance(guest_ssh_options, dict)
            or not isinstance(workspace_path, str)
            or workspace_path not in (contract.SYSTEM_WORKSPACE, contract.DEFAULT_WORKSPACE)):
        raise Refused("profile guest readiness identity or workspace is invalid")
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
            readiness_options = {"workspace_path": workspace_path}
            if include_metrics_plugin is not None:
                readiness_options["include_metrics_plugin"] = include_metrics_plugin
            command = contract.readiness_checks(**readiness_options)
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
                               workspace_path: str,
                               guest_ssh_options: dict,
                               timeout: float = 20) -> None:
    checker = _guest_compatibility_module()
    if (not isinstance(guest_ssh_options, dict)
            or workspace_path not in (checker.SYSTEM_WORKSPACE, checker.DEFAULT_WORKSPACE)):
        raise Refused("profile guest compatibility identity or workspace is invalid")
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
        raise Refused("profile workspace assignment helper is unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _guest_workspace_mount(*, guest_ssh_options: dict,
                           timeout: float = 20) -> None:
    command = (
        "set -eu; test ! -L /workspace; mountpoint -q /workspace; "
        "test \"$(findmnt -n -o FSTYPE --target /workspace)\" = virtiofs; "
        "test \"$(findmnt -n -o SOURCE --target /workspace)\" = workspace; "
        "test -w /workspace")
    if _guest_ssh_with_options(command, guest_ssh_options, timeout=timeout) != 0:
        raise Refused("guest did not mount the approved host directory at /workspace")

#!/usr/bin/env python3
"""Exercise hosted profile qualification and diagnostic-only profile preparation.

This qualification is intended only for a fresh disposable hosted-KVM runner
after the fixed production installer has enrolled its unprivileged owner.
The manual diagnostic preparation mode provisions and assigns a profile but
returns before starting the production workspace service or QEMU.
"""

from __future__ import annotations

import base64
import errno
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
import select
import shlex
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid

REPO = pathlib.Path(__file__).resolve().parent.parent
PROFILE_NAME = "ci-profile"
PROFILE_PEER_NAME = "ci-profile-peer"
PROFILE_QUALIFICATION_NAMES = (PROFILE_NAME, PROFILE_PEER_NAME)
TRUST_KEY = pathlib.Path("/etc/little-mester-vm/profile-control-trust.pem")
OWNER_RECORD = pathlib.Path("/etc/little-mester-vm/profile-control-owner.json")
CONTROL_HELPER = pathlib.Path("/usr/libexec/little-mester-vm/profile-control")
CONTROL_SUDOERS = pathlib.Path("/etc/sudoers.d/little-mester-vm-profile-control")
SHA_RE = re.compile(r"[0-9a-f]{40}\Z")
PROFILE_STARTED = False
PROFILE_QUALIFICATION_PHASE = "preflight"
PROFILE_LAST_COMMAND: list[str] | None = None
PROFILE_LAST_COMMAND_STAGE: str | None = None
PROFILE_LAST_COMMAND_RESULT: dict[str, object] | None = None
PROFILE_LAST_COMMAND_SEQUENCE = 0
PROFILE_QUALIFICATION_ATTEMPT_COMMAND_SEQUENCE = 0
PROFILE_QUALIFICATION_ATTEMPT_UNIT: str | None = None
PROFILE_QUALIFICATION_DIAGNOSTIC_UNIT: str | None = None
PROFILE_JOURNAL_CURSOR: str | None = None
CANDIDATE_UNIT_OWNERS: dict[str, dict[str, object]] = {}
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
WORKSPACE_JOURNAL_EXEC_FAILURE_RE = re.compile(
    r"Failed at step EXEC spawning /usr/bin/virtiofsd: "
    r"(No such file or directory|Permission denied|Exec format error|Input/output error)")
WORKSPACE_JOURNAL_EXIT_RE = re.compile(
    r"(Main|Control) process exited, code=(exited|killed|dumped), "
    r"status=([0-9]{1,3})(?:/[A-Z0-9_]{1,40})?")
# Independently specified virtiofsd post-setup capability contract. Keep this
# separate from the launcher constant so a policy drift fails hosted checks.
EXPECTED_DAEMON_CAPS = frozenset((0, 1, 3, 4, 6, 7, 27, 31))
EXPECTED_BOOTSTRAP_CAPS = frozenset((
    "CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_FSETID CAP_SETGID CAP_SETUID "
    "CAP_SETPCAP CAP_SYS_CHROOT CAP_SYS_ADMIN CAP_MKNOD CAP_SETFCAP").split())
PROFILE_WORKSPACE_UNIT_RE = re.compile(
    r"little-mester-vm-profile-[0-9a-f]{12}-workspace(?:-candidate)?\.service\Z")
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
SINGLETON_CI = load_module("ci_kvm_system_unit", REPO / "tests/ci-kvm-system-unit.py")
SYSTEM_ACCEPTANCE = load_module("ci_system_acceptance", REPO / "lib/vm/system-acceptance.py")
STAGE_REPORTING = SINGLETON_CI.STAGE_REPORTING
Stage = STAGE_REPORTING.Stage
CI_INSTALL_PREFIX = SINGLETON_CI.CI_INSTALL_PREFIX
CI_INSTALL_PARENT = SINGLETON_CI.CI_INSTALL_PARENT


def run(argv: list[str], *, timeout: int = 60, check: bool = True,
        env: dict[str, str] | None = None, reporter=None, stage: Stage | None = None,
        diagnostic_stage: str | None = None,
        progress_interval: float = 0, progress=None,
        capture_diagnostics: bool = False) -> subprocess.CompletedProcess:
    global PROFILE_LAST_COMMAND, PROFILE_LAST_COMMAND_STAGE, PROFILE_LAST_COMMAND_RESULT
    global PROFILE_LAST_COMMAND_SEQUENCE
    global PROFILE_QUALIFICATION_PHASE
    PROFILE_LAST_COMMAND_SEQUENCE += 1
    PROFILE_LAST_COMMAND = list(argv)
    PROFILE_LAST_COMMAND_STAGE = stage.value if stage is not None else diagnostic_stage
    PROFILE_LAST_COMMAND_RESULT = None
    if stage is not None:
        PROFILE_QUALIFICATION_PHASE = stage.value
    elif diagnostic_stage is not None:
        PROFILE_QUALIFICATION_PHASE = diagnostic_stage
    try:
        if capture_diagnostics:
            result = STAGE_REPORTING.run_process(
                argv, timeout=timeout, capture=True, stream=True,
                output_limit=SINGLETON_CI.DIAGNOSTIC_CAPTURE_LIMIT,
                reporter=reporter, stage=stage, operation=pathlib.Path(argv[0]).name,
                progress_interval=progress_interval, progress=progress, env=env)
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


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def begin_profile_qualification_attempt(unit: str | None, phase: str, *,
                                        diagnostic_unit: str | None = None) -> None:
    """Separate each attempt's command evidence from earlier qualification work."""
    global PROFILE_QUALIFICATION_ATTEMPT_COMMAND_SEQUENCE
    global PROFILE_QUALIFICATION_ATTEMPT_UNIT, PROFILE_QUALIFICATION_DIAGNOSTIC_UNIT
    global PROFILE_QUALIFICATION_PHASE
    PROFILE_QUALIFICATION_ATTEMPT_COMMAND_SEQUENCE = PROFILE_LAST_COMMAND_SEQUENCE
    PROFILE_QUALIFICATION_ATTEMPT_UNIT = unit
    PROFILE_QUALIFICATION_DIAGNOSTIC_UNIT = unit if diagnostic_unit is None else diagnostic_unit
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
            key: result[key] for key in ("returncode", "timeout", "truncated")
            if key in result and (result[key] is None or type(result[key]) in (int, float, bool))
        }
        stdout_value = result.get("stdout")
        stderr_value = result.get("stderr")
        stdout = (_diagnostic_text(stdout_value, limit=8000) or "[empty]"
                  if isinstance(stdout_value, (str, bytes)) else None)
        stderr = (_diagnostic_text(stderr_value, limit=8000) or "[empty]"
                  if isinstance(stderr_value, (str, bytes)) else None)
    selected_unit = unit if unit is not None else PROFILE_QUALIFICATION_DIAGNOSTIC_UNIT
    if not isinstance(selected_unit, str) or PROFILE_WORKSPACE_UNIT_RE.fullmatch(selected_unit) is None:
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
              check: bool = True, capture_diagnostics: bool = False
              ) -> subprocess.CompletedProcess:
    timer = STAGE_REPORTING.StageTimer()
    with timer.timed_stage(label):
        return run(argv, timeout=timeout, check=check, env=env, reporter=timer,
                   stage=label, progress_interval=15, progress=progress,
                   capture_diagnostics=capture_diagnostics)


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


def verify_profile_host_preparation() -> None:
    """Prove profile enrollment created shared storage, not the fixed singleton VM."""
    state_parent = pathlib.Path("/var/lib/little-mester-vm")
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
        pathlib.Path("/var/lib/little-mester-vm/disk.qcow2"),
        pathlib.Path("/var/lib/little-mester-vm/seed.iso"),
        pathlib.Path("/var/lib/little-mester-vm/profiles"),
        pathlib.Path("/var/lib/little-mester-vm/bases"),
        pathlib.Path("/usr/lib/little-mester-vm/parent-provision.py"),
        *(pathlib.Path("/etc/systemd/system") / unit
          for unit in SYSTEM_ACCEPTANCE.SYSTEM_UNITS),
    )
    for path in absent:
        assert_absent(path)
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


def create_signed_bundle(sha: str, directory: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path,
                                                                     pathlib.Path, pathlib.Path]:
    private_key = directory / "ephemeral-profile-signing-key.pem"
    public_key = directory / "ephemeral-profile-signing-key.pub.pem"
    bundle_path = directory / "profile-control.tar"
    signature_path = directory / "profile-control.tar.sig"
    run(["/usr/bin/openssl", "genpkey", "-algorithm", "ED25519",
         "-out", str(private_key)], timeout=15, capture_diagnostics=True)
    run(["/usr/bin/openssl", "pkey", "-in", str(private_key), "-pubout",
         "-out", str(public_key)], timeout=15, capture_diagnostics=True)

    entries = PROFILE_INSTALLER.PROFILE_CONTROL_BUNDLE_FILES
    with bundle_path.open("wb") as output:
        with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for relative, (_destination, mode) in sorted(entries.items()):
                payload = SINGLETON_CI.git_object_bytes(sha, relative)
                info = tarfile.TarInfo(relative)
                info.mode = mode
                info.uid = info.gid = 0
                info.uname = info.gname = "root"
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))
    os.chmod(private_key, 0o600)
    os.chmod(public_key, 0o600)
    os.chmod(bundle_path, 0o600)
    run(["/usr/bin/openssl", "pkeyutl", "-sign", "-rawin", "-inkey",
         str(private_key), "-in", str(bundle_path), "-out", str(signature_path)],
        timeout=20, capture_diagnostics=True)
    require(signature_path.stat().st_size == 64, "ephemeral Ed25519 signature was not 64 bytes")
    os.chmod(signature_path, 0o600)
    return private_key, public_key, bundle_path, signature_path


def pty_ssh(env: dict[str, str], *, timeout: int = 90, reporter=None) -> None:
    pid, master = pty.fork()
    if pid == 0:
        os.execve(str(REPO / "lab"), [str(REPO / "lab"), "vm", "profile", "ssh", PROFILE_NAME], env)
    output = bytearray()
    deadline = time.monotonic() + timeout
    started = time.monotonic()
    next_progress = started + 15
    sent_exit = False
    status = None
    try:
        while time.monotonic() < deadline:
            ready, _, _ = select.select([master], [], [], min(1.0, deadline - time.monotonic()))
            if ready:
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    chunk = b""
                if chunk:
                    output.extend(chunk)
                    if len(output) > 32768:
                        del output[:-16384]
                    if not sent_exit and (b"$ " in output or b"# " in output):
                        os.write(master, b"exit\n")
                        sent_exit = True
                elif status is None:
                    waited, raw_status = os.waitpid(pid, os.WNOHANG)
                    if waited == pid:
                        status = raw_status
                        break
            if not sent_exit and time.monotonic() + 5 >= deadline:
                os.write(master, b"exit\n")
                sent_exit = True
            now = time.monotonic()
            if reporter is not None and now >= next_progress:
                reporter.progress(
                    Stage.PROFILE_INTERACTIVE_SSH,
                    elapsed_ms=max(0, round((now - started) * 1000)),
                    phase="waiting-for-interactive-prompt" if not sent_exit else "closing-session",
                    bytes_received=len(output))
                next_progress = now + 15
            waited, raw_status = os.waitpid(pid, os.WNOHANG)
            if waited == pid:
                status = raw_status
                break
        if status is None:
            os.killpg(pid, signal.SIGTERM)
            try:
                _, status = os.waitpid(pid, 0)
            except ChildProcessError:
                status = None
            raise RuntimeError(f"public profile SSH session exceeded {timeout}s: "
                               f"{SINGLETON_CI.sanitize_diagnostic_output(output.decode(errors='replace'))[-2000:]}")
        exit_code = os.waitstatus_to_exitcode(status)
        require(exit_code == 0, "public profile SSH command failed: "
                + SINGLETON_CI.sanitize_diagnostic_output(output.decode(errors="replace"))[-2000:])
        require(sent_exit, "public profile SSH did not reach an interactive shell prompt")
    finally:
        try:
            os.close(master)
        except OSError:
            pass


def profile_guest_ssh(instance, command: str, *, timeout: int = 45) -> bytes:
    """Run one fixed qualification command using the profile's canonical key paths."""
    lifecycle = CONTROL._system_vm(instance)
    argv = lifecycle.guest_ssh_argv(
        ssh_port=instance.ssh_port, identity_file=instance.control_key,
        known_hosts=instance.known_hosts, tty=False)
    argv.append(command)
    result = subprocess.run(
        argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=timeout, check=False,
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": pwd.getpwuid(
            instance.owner_uid).pw_dir, "LANG": "C", "LC_ALL": "C"})
    if result.returncode:
        diagnostic = SINGLETON_CI.sanitize_diagnostic_output(
            result.stderr.decode("utf-8", errors="replace"))[-1200:]
        raise RuntimeError(f"strict profile guest SSH command failed ({result.returncode}): "
                           f"{diagnostic}")
    return result.stdout


def pty_tui(env: dict[str, str], *, timeout: int = 45, reporter=None) -> None:
    """Exercise the public TUI route without submitting a prompt or making a model call."""
    pid, master = pty.fork()
    if pid == 0:
        os.execve(str(REPO / "lab"),
                  [str(REPO / "lab"), "vm", "profile", "tui", PROFILE_NAME], env)
    output = bytearray()
    started = time.monotonic()
    deadline = started + timeout
    interrupt_at = started + 8
    next_progress = started + 10
    interrupted = False
    status = None
    try:
        while time.monotonic() < deadline:
            ready, _, _ = select.select([master], [], [], min(1.0, deadline-time.monotonic()))
            if ready:
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    chunk = b""
                if chunk:
                    output.extend(chunk)
                    if len(output) > 32768:
                        del output[:-16384]
            if not interrupted and (time.monotonic() >= interrupt_at or len(output) >= 256):
                os.write(master, b"\x03")
                interrupted = True
            waited, raw_status = os.waitpid(pid, os.WNOHANG)
            if waited == pid:
                status = raw_status
                break
            now = time.monotonic()
            if reporter is not None and now >= next_progress:
                reporter.progress(Stage.PROFILE_TUI,
                                  elapsed_ms=round((time.monotonic()-started)*1000),
                                  bytes_received=len(output), interrupted=interrupted)
                next_progress = now + 10
        if status is None:
            os.killpg(pid, signal.SIGTERM)
            try:
                _, status = os.waitpid(pid, 0)
            except ChildProcessError:
                status = None
            raise RuntimeError("public profile TUI route did not exit after Ctrl+C")
        exit_code = os.waitstatus_to_exitcode(status)
        require(exit_code in (0, 130), f"profile TUI returned unexpected SSH status {exit_code}")
        require(interrupted and len(output) >= 32,
                "profile TUI did not produce an interactive terminal session")
    finally:
        try:
            os.close(master)
        except OSError:
            pass


def verify_profile_network(instance) -> None:
    state = SINGLETON_CI.service_state(instance.vm_unit)
    SYSTEM_ACCEPTANCE._network_checks(
        state, ssh_port=instance.ssh_port, proxy_port=instance.proxy_port,
        metrics_port=instance.metrics_port, metrics_socket=str(instance.metrics_socket),
        metrics_user=instance.vm_user, metrics_unit=instance.metrics_unit,
        proxy_unit=instance.proxy_unit,
        state_reader=SINGLETON_CI.service_state)


def verify_profile_workspace(instance, workspace: pathlib.Path, expected: str) -> pathlib.Path:
    host_input = workspace / ".profile-host-fixture"
    host_input.write_text(expected, encoding="ascii")
    host_input.chmod(0o600)
    guest_output = ".profile-guest-fixture"
    script = (
        "import os,stat\n"
        f"source='/workspace/{host_input.name}'\n"
        "fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW)\n"
        "try:\n"
        " st=os.fstat(fd)\n"
        " assert stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode)==0o600\n"
        f" assert os.read(fd,4096)=={expected!r}.encode('ascii')\n"
        "finally: os.close(fd)\n"
        f"target='/workspace/{guest_output}'\n"
        "fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)\n"
        "try:\n"
        f" data={('guest-workspace-' + expected)!r}.encode('ascii')\n"
        " assert os.write(fd,data)==len(data)\n"
        " os.fsync(fd)\n"
        "finally: os.close(fd)\n"
    )
    profile_guest_ssh(instance, f"python3 -I -c {shlex.quote(script)}")
    written = workspace / guest_output
    info = os.lstat(written)
    require(stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
            and info.st_uid == instance.owner_uid and stat.S_IMODE(info.st_mode) == 0o600
            and written.read_text(encoding="ascii") == "guest-workspace-" + expected,
            "guest workspace writes did not reach the exact assigned host directory")
    verify_profile_workspace_secondary_gid(instance, workspace, expected)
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
        "import os,stat\n"
        "root='/workspace/.profile-secondary-gid'\n"
        "source=root+'/host'\n"
        "fd=os.open(source,os.O_RDWR|os.O_NOFOLLOW)\n"
        "try:\n"
        " st=os.fstat(fd)\n"
        f" assert st.st_uid==1000 and st.st_gid=={guest_gid}\n"
        " assert stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode)==0o600\n"
        f" assert os.read(fd,4096)=={expected!r}.encode('ascii')\n"
        f" data={('-guest-' + expected)!r}.encode('ascii')\n"
        " assert os.write(fd,data)==len(data)\n"
        " os.fsync(fd)\n"
        "finally: os.close(fd)\n"
        "os.rename(source,root+'/renamed')\n"
        "fd=os.open(root+'/guest',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)\n"
        "try:\n"
        f" data={('secondary-guest-' + expected)!r}.encode('ascii')\n"
        " assert os.write(fd,data)==len(data)\n"
        " os.fsync(fd)\n"
        " st=os.fstat(fd)\n"
        f" assert st.st_uid==1000 and st.st_gid=={guest_gid}\n"
        " assert stat.S_IMODE(st.st_mode)==0o600\n"
        "finally: os.close(fd)\n"
    )


def verify_profile_workspace_secondary_gid(instance, workspace: pathlib.Path, expected: str) -> None:
    require(os.geteuid() == instance.owner_uid,
            "secondary-GID host editing must run as the enrolled owner")
    host_gid, guest_gid = profile_workspace_secondary_gid(instance.owner_uid)
    directory = workspace / ".profile-secondary-gid"
    directory.mkdir(mode=0o700)
    # These are newly created CI fixtures, not permission repairs to user data.
    os.chown(directory, -1, host_gid)
    directory.chmod(0o2700)
    source = directory / "host"
    with source.open("xb") as stream:
        stream.write(expected.encode("ascii"))
    source.chmod(0o600)
    original = os.lstat(source)
    require(original.st_uid == instance.owner_uid and original.st_gid == host_gid,
            "owner-owned secondary-GID fixture did not inherit its host group")
    profile_guest_ssh(instance, "python3 -I -c " + shlex.quote(
        profile_workspace_secondary_gid_script(expected, guest_gid)))
    renamed = directory / "renamed"
    created = directory / "guest"
    for path, contents in ((renamed, expected + "-guest-" + expected),
                           (created, "secondary-guest-" + expected)):
        info = os.lstat(path)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == instance.owner_uid
                and info.st_gid == host_gid and stat.S_IMODE(info.st_mode) == 0o600
                and path.read_text(encoding="ascii") == contents,
                "guest changed secondary-GID owner/mode/group or lost workspace data")
        if path == renamed:
            require((info.st_dev, info.st_ino) == (original.st_dev, original.st_ino),
                    "guest rename replaced the secondary-GID fixture inode")
    # Ordinary host owner writes must remain possible after guest create/write.
    with created.open("ab") as stream:
        stream.write(b"-host-edit")
    verify_profile_workspace_secondary_gid_readback(instance, expected)
    profile_guest_ssh(instance, "python3 -I -c " + shlex.quote(
        "import os; os.unlink('/workspace/.profile-secondary-gid/renamed')"))
    require(not renamed.exists(), "guest could not unlink the owner-owned secondary-GID fixture")
    require(stat.S_IMODE(directory.stat().st_mode) == 0o2700,
            "guest changed the secondary-GID fixture directory mode")
    print("profile_workspace_secondary_gid=PASS owner_owned=true host_edit=true "
          "guest_read_write_create_rename_unlink=true", flush=True)


def verify_profile_workspace_secondary_gid_readback(instance, expected: str) -> None:
    _host_gid, guest_gid = profile_workspace_secondary_gid(instance.owner_uid)
    script = (
        "import os,stat\n"
        "fd=os.open('/workspace/.profile-secondary-gid/guest',os.O_RDONLY|os.O_NOFOLLOW)\n"
        "try:\n"
        " st=os.fstat(fd)\n"
        f" assert st.st_uid==1000 and st.st_gid=={guest_gid}\n"
        " assert stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode)==0o600\n"
        f" assert os.read(fd,4096)=={('secondary-guest-' + expected + '-host-edit')!r}.encode('ascii')\n"
        "finally: os.close(fd)\n"
    )
    profile_guest_ssh(instance, "python3 -I -c " + shlex.quote(script))


def verify_profile_workspace_readback(instance, path: pathlib.Path, expected: str) -> None:
    script = (
        "import os,stat\n"
        f"p='/workspace/{path.name}'\n"
        "fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)\n"
        "try:\n"
        " st=os.fstat(fd)\n"
        " assert stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode)==0o600\n"
        f" assert os.read(fd,4096)=={('guest-workspace-' + expected)!r}.encode('ascii')\n"
        "finally: os.close(fd)\n"
    )
    profile_guest_ssh(instance, f"python3 -I -c {shlex.quote(script)}")
    verify_profile_workspace_secondary_gid_readback(instance, expected)


def profile_workspace_export_absence_command(filename: str) -> str:
    """Probe one safe leaf under /workspace without allowing path traversal."""
    if (not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", filename)
            or filename in (".", "..")):
        raise RuntimeError("workspace export probe requires one safe leaf name")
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


def qualify_public_workspace_reassignment(
        instance, peer_instance, workspace_a: pathlib.Path, workspace_b: pathlib.Path,
        workspace_denied: pathlib.Path, workspace_a_token: str,
        persistence_marker: str, persistence_value: str, env: dict[str, str]):
    """Exercise stopped A→B reassignment and retained assignment through public CLI routes."""
    global PROFILE_QUALIFICATION_PHASE
    require(instance.workspace_path == workspace_a,
            "primary profile is not currently assigned to workspace A")
    require((workspace_a / ".profile-host-fixture").read_text(encoding="ascii")
            == workspace_a_token,
            "workspace A fixture changed before public reassignment")
    require(not (workspace_b / ".profile-host-fixture").exists(),
            "workspace B is not a fresh export-isolation fixture")
    require(not any(workspace_denied.iterdir()),
            "active-reassignment denial fixture is not empty")

    def unit_signature(target):
        result = {}
        for unit in (target.vm_unit, target.proxy_unit,
                     target.workspace_unit, target.metrics_unit):
            state = SINGLETON_CI.service_state(unit)
            result[unit] = (state.get("ActiveState"), state.get("MainPID"))
        return result

    def require_peer_unchanged(expected, label: str) -> None:
        observed = unit_signature(peer_instance)
        require(observed == expected and all(
            active == "active" and pid is not None and int(pid) > 1
            for active, pid in observed.values()),
            f"{label} changed or stopped the same-SHA peer profile")

    initial_primary = unit_signature(instance)
    initial_peer = unit_signature(peer_instance)
    require(all(active == "active" and pid is not None and int(pid) > 1
                for active, pid in initial_primary.values()),
            "public workspace reassignment requires an active primary profile")
    require_peer_unchanged(initial_peer, "initial profile state")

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
            and unchanged.workspace_path == workspace_a,
            "refused active reassignment changed the committed workspace")
    require(unit_signature(unchanged) == initial_primary,
            "refused active reassignment changed the primary service lifecycle")
    require_peer_unchanged(initial_peer, "refused active reassignment")
    require(not any(workspace_denied.iterdir()),
            "refused active reassignment modified its candidate workspace")

    PROFILE_QUALIFICATION_PHASE = "profile_public_workspace_down_for_reassignment"
    run([str(REPO / "lab"), "vm", "profile", "down", PROFILE_NAME],
        timeout=90, env=env, capture_diagnostics=True,
        diagnostic_stage=PROFILE_QUALIFICATION_PHASE)
    stopped = unit_signature(unchanged)
    require(all(active in ("inactive", "failed") and pid == "0"
                for active, pid in stopped.values()),
            "public profile down did not stop every primary service before reassignment")
    require_peer_unchanged(initial_peer, "primary profile down")

    PROFILE_QUALIFICATION_PHASE = "profile_public_workspace_reassign_a_to_b"
    run([str(REPO / "lab"), "vm", "profile", "up", PROFILE_NAME,
         "--dir", str(workspace_b), "--reassign"],
        timeout=1050, env=env, capture_diagnostics=True,
        diagnostic_stage=PROFILE_QUALIFICATION_PHASE)
    mapping, reassigned = load_qualification_instance(
        PROFILE_NAME, instance.owner_uid, instance.runtime_sha)
    require(mapping.get("workspace", {}).get("path") == str(workspace_b)
            and reassigned.workspace_path == workspace_b
            and mapping.get("runtime", {}).get("sha") == instance.runtime_sha,
            "public A→B reassignment did not preserve the pinned profile mapping")
    verify_profile_workspace_service(reassigned, reassigned.owner_uid, workspace_b)
    require_peer_unchanged(initial_peer, "public A→B reassignment")
    profile_guest_ssh(
        reassigned, profile_workspace_export_absence_command(".profile-host-fixture"))
    workspace_b_token = "workspace-b-token"
    workspace_b_guest_file = verify_profile_workspace(
        reassigned, workspace_b, workspace_b_token)
    require((workspace_a / ".profile-host-fixture").read_text(encoding="ascii")
            == workspace_a_token,
            "public A→B reassignment modified the detached workspace A")
    require(workspace_b_guest_file.read_text(encoding="ascii")
            == "guest-workspace-" + workspace_b_token,
            "guest write after A→B reassignment did not reach workspace B")
    profile_guest_ssh(reassigned, SYSTEM_ACCEPTANCE._guest_persistence_marker_command(
        "verify", persistence_marker, persistence_value))
    print("profile_public_workspace_reassign=PASS from=A to=B old_export=isolated "
          "disk_persistence=true", flush=True)

    PROFILE_QUALIFICATION_PHASE = "profile_public_workspace_reassign_retained"
    run([str(REPO / "lab"), "vm", "profile", "down", PROFILE_NAME],
        timeout=90, env=env, capture_diagnostics=True,
        diagnostic_stage=PROFILE_QUALIFICATION_PHASE)
    stopped = unit_signature(reassigned)
    require(all(active in ("inactive", "failed") and pid == "0"
                for active, pid in stopped.values()),
            "public profile down did not stop every service before retained-assignment start")
    require_peer_unchanged(initial_peer, "primary profile down after reassignment")
    run([str(REPO / "lab"), "vm", "profile", "up", PROFILE_NAME],
        timeout=1050, env=env, capture_diagnostics=True,
        diagnostic_stage=PROFILE_QUALIFICATION_PHASE)
    mapping, retained = load_qualification_instance(
        PROFILE_NAME, instance.owner_uid, instance.runtime_sha)
    require(mapping.get("workspace", {}).get("path") == str(workspace_b)
            and retained.workspace_path == workspace_b,
            "public up without --dir did not retain workspace B")
    verify_profile_workspace_service(retained, retained.owner_uid, workspace_b)
    verify_profile_workspace_readback(
        retained, workspace_b_guest_file, workspace_b_token)
    profile_guest_ssh(retained, SYSTEM_ACCEPTANCE._guest_persistence_marker_command(
        "verify", persistence_marker, persistence_value))
    profile_guest_ssh(retained, SYSTEM_ACCEPTANCE._guest_persistence_marker_command(
        "remove", persistence_marker, persistence_value))
    require((workspace_a / ".profile-host-fixture").read_text(encoding="ascii")
            == workspace_a_token,
            "retained workspace-B start modified detached workspace A")
    require_peer_unchanged(initial_peer, "up without --dir after reassignment")
    print("profile_public_workspace_reassign_retained=PASS workspace=B "
          "up_without_dir=true peer_unchanged=true", flush=True)
    return retained


def profile_metrics_identity(instance) -> tuple[str, int]:
    command = (
        "python3 -I -c 'import json,urllib.request; "
        "r=urllib.request.urlopen(\"http://10.0.2.100:19532/metrics\",timeout=3); "
        "print(json.dumps(json.load(r),separators=(\",\",\":\")))'")
    payload = json.loads(profile_guest_ssh(instance, command))
    require(isinstance(payload.get("run_id"), str)
            and re.fullmatch(r"[0-9a-f]{32}", payload["run_id"]) is not None
            and type(payload.get("sequence")) is int,
            "profile metrics endpoint omitted its isolated process identity")
    return payload["run_id"], payload["sequence"]


def profile_metrics_history(instance) -> list[dict[str, object]]:
    command = (
        "python3 -I -c 'import json,urllib.request; "
        "r=urllib.request.urlopen(\"http://10.0.2.100:19532/history?n=60\",timeout=3); "
        "print(json.dumps(json.load(r),separators=(\",\",\":\")))'")
    history = json.loads(profile_guest_ssh(instance, command))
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


_PROFILE_WORKSPACE_PROCESS_PROBE = r'''import errno,json,os,sys
peer_pid=int(sys.argv[1]); peer_namespace=sys.argv[2]
if (os.getuid()!=0 or os.getgid()!=0
        or os.readlink("1/ns/pid",dir_fd=proc_root)==peer_namespace):
 raise SystemExit("workspace process identity or PID namespace is not isolated")
try:
 fd=os.open(f"{peer_pid}/status",os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=proc_root)
 os.close(fd)
except OSError as error:
 if error.errno not in (errno.EACCES,errno.EPERM,errno.ENOENT,errno.ESRCH):
  raise SystemExit("peer process visibility probe did not fail with access denial")
else:
 raise SystemExit("workspace service can inspect another same-owner profile process")
try:
 os.kill(peer_pid,0)
except OSError as error:
 if error.errno not in (errno.EACCES,errno.EPERM,errno.ESRCH):
  raise SystemExit("peer process signal probe did not fail with permission denial")
else:
 raise SystemExit("workspace service can signal another same-owner profile process")
try:
 fd=os.open("../../../../../../etc/passwd",os.O_RDONLY|os.O_CLOEXEC,dir_fd=proc_root)
 os.close(fd)
except OSError as error:
 if error.errno not in (errno.ENOENT,errno.ENOTDIR,errno.EACCES,errno.EPERM):
  raise SystemExit("proc-directory parent traversal failed unexpectedly")
else:
 raise SystemExit("retained proc descriptor can escape to the host root")
print(json.dumps({"peer_process_hidden":True,"peer_signal_blocked":True,"proc_parent_escape_blocked":True},
                 sort_keys=True,separators=(",",":")))
'''


_PROFILE_WORKSPACE_NSENTER = r'''import ctypes,errno,json,os,stat,sys
target=int(sys.argv[1]); peer_pid=int(sys.argv[2]); probe=sys.argv[3]
if (not 1<target<2**31 or not 1<peer_pid<2**31
        or not isinstance(probe,str) or len(probe)>8192):
 raise SystemExit("invalid workspace process namespace probe input")
peer_namespace=os.readlink(f"/proc/{peer_pid}/ns/pid")
libc=ctypes.CDLL(None,use_errno=True)
root_fd=os.open(f"/proc/{target}/root",os.O_PATH|os.O_DIRECTORY|os.O_CLOEXEC)
proc_fds=[]
for value in os.listdir(f"/proc/{target}/fd"):
 path=f"/proc/{target}/fd/{value}"
 if os.readlink(path).endswith("/1/fd"):
  proc_fds.append(os.open(path+"/../..",os.O_PATH|os.O_DIRECTORY|os.O_CLOEXEC))
if len(proc_fds)!=1: raise SystemExit("actual workspace fresh-proc descriptor is unavailable")
proc_root=proc_fds[0]
namespace_fds=[os.open(f"/proc/{target}/ns/{name}",os.O_RDONLY|os.O_CLOEXEC)
               for name in ("user","mnt","pid","net")]
for fd in namespace_fds:
 if libc.setns(fd,0)!=0: raise SystemExit("cannot enter actual workspace namespaces")
 os.close(fd)
os.setgroups([]); os.setresgid(0,0,0); os.setresuid(0,0,0)
child=os.fork()
if child:
 os.close(root_fd); os.close(proc_root)
 _,status=os.waitpid(child,0)
 raise SystemExit(os.waitstatus_to_exitcode(status))
fds=[int(value) for value in os.listdir("/proc/self/fd")]
os.fchdir(root_fd); os.chroot("."); os.chdir("/")
for fd in fds:
 if fd not in (0,1,2,proc_root):
  try: os.close(fd)
  except OSError as error:
   if error.errno!=errno.EBADF: raise
# Match the daemon's effective/permitted set, not the observer's initial-root
# privileges. No interpreter, libraries, or host namespace handles are exported
# to the production daemon; this finite observer is preloaded before chroot.
class Header(ctypes.Structure):
 _fields_=[("version",ctypes.c_uint32),("pid",ctypes.c_int)]
class Data(ctypes.Structure):
 _fields_=[("effective",ctypes.c_uint32),("permitted",ctypes.c_uint32),("inheritable",ctypes.c_uint32)]
for cap in range(64):
 if libc.prctl(24,cap,0,0,0)!=0 and ctypes.get_errno()!=errno.EINVAL:
  raise SystemExit("cannot drop observer bounding capabilities")
mask=sum(1<<cap for cap in (0,1,3,4,6,7,27,31))
header=Header(0x20080522,0); data=(Data*2)(Data(mask,mask,0),Data(0,0,0))
if libc.capset(ctypes.byref(header),ctypes.byref(data))!=0 or libc.prctl(38,1,0,0,0)!=0:
 raise SystemExit("cannot scope observer credentials")
sys.argv=["probe",str(peer_pid),peer_namespace]
exec(probe)
'''


def probe_service_namespace(instance, role: str, target_instance,
                            *, workspace_marker: tuple[str, str] | None = None,
                            peer_pid: int | None = None,
                            shared_runtime: tuple[pathlib.Path, str] | None = None,
                            workspace_only: bool = False) -> None:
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
    result = run(["/usr/bin/sudo", "-n", "/usr/bin/python3", "-I", "-c",
                  _PROFILE_NAMESPACE_PROBE, str(pid), str(service.pw_uid),
                   str(service.pw_gid), payload, role], timeout=20, capture_diagnostics=True)
    try:
        evidence = json.loads(result.stdout)
    except (TypeError, json.JSONDecodeError) as error:
        raise RuntimeError(f"profile {role} namespace probe evidence is malformed") from error
    require(type(evidence) is dict
            and evidence.get("denied") == [row["label"] for row in targets]
            and evidence.get("workspace_marker") == ("own-only" if marker else None)
            and evidence.get("shared_runtime") == ("read-only" if runtime else None),
            f"profile {role} namespace did not deny all peer-private artifacts")
    if workspace_marker is not None:
        require(role == "workspace" and peer_pid is not None and peer_pid > 1,
                "same-owner process probe requires the live workspace service")
        process_result = run(
            ["/usr/bin/sudo", "-n", "/usr/bin/python3", "-I", "-c",
             _PROFILE_WORKSPACE_NSENTER, str(pid), str(peer_pid),
             _PROFILE_WORKSPACE_PROCESS_PROBE],
            timeout=20, capture_diagnostics=True)
        try:
            process_evidence = json.loads(process_result.stdout)
        except (TypeError, json.JSONDecodeError) as error:
            raise RuntimeError("same-owner workspace process evidence is malformed") from error
        require(type(process_evidence) is dict
                 and process_evidence.get("peer_process_hidden") is True
                 and process_evidence.get("peer_signal_blocked") is True
                 and process_evidence.get("proc_parent_escape_blocked") is True,
                "workspace PID namespace did not deny same-owner peer process access")


def qualify_cross_profile_isolation(first, second, first_workspace: pathlib.Path,
                                    second_workspace: pathlib.Path,
                                    first_marker: tuple[str, str],
                                    second_marker: tuple[str, str]) -> None:
    require(first.name != second.name and first.vm_uid != second.vm_uid
            and first.proxy_uid != second.proxy_uid
            and first.runtime_sha == second.runtime_sha,
            "cross-profile fixtures do not have distinct service identities and shared pinned code")
    for instance in (first, second):
        evidence = verify_private_artifacts_exist(instance)
        require(len(evidence) == 14, "cross-profile fixture omitted a private artifact class")
    runtime_manifest = CI_INSTALL_PARENT / first.runtime_sha / "manifest.json"
    runtime_manifest_bytes = SINGLETON_CI.protected_file_bytes(
        runtime_manifest, limit=1024 * 1024)
    runtime_manifest_digest = hashlib.sha256(runtime_manifest_bytes).hexdigest()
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
        probe_service_namespace(
            source, "workspace", target,
            workspace_marker=(own_marker[0], own_marker[1]),
            peer_pid=peer_workspace_pid)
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
    print("profile_cross_isolation=PASS directions=both roles=vm,metrics,proxy,workspace "
          "private_artifacts=14 metrics_history=isolated peer_process=hidden-and-unsignalable "
          "same_sha_runtime=read-only", flush=True)


def cleanup_profile(owner_uid: int, sha: str, *, name: str = PROFILE_NAME, reporter=None,
                    stage: Stage = Stage.PROFILE_FINAL_CLEANUP) -> None:
    instance = CONTROL._instance(name, owner_uid, sha)
    unit_root = pathlib.Path("/etc/systemd/system")
    unit_files = {unit_root / unit: SINGLETON_CI.protected_path_lstat(unit_root / unit)
                  for unit in (instance.vm_unit, instance.proxy_unit,
                               instance.workspace_unit, instance.metrics_unit)}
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
        for path in runtime_evidence:
            require(SINGLETON_CI.protected_path_lstat(path) is None,
                    f"profile runtime evidence remains without installed units: {path.name}")
        print("profile_cleanup=PASS no_profile_unit=true")
        return
    if any(info is not None for info in unit_files.values()):
        owner = pwd.getpwuid(owner_uid)
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": owner.pw_dir,
               "LANG": "C", "LC_ALL": "C", "TERM": "xterm-256color"}
        result = run([str(REPO / "lab"), "vm", "profile", "down", name],
            timeout=90, check=False, env=env, reporter=reporter, stage=stage,
            progress_interval=15 if reporter is not None else 0,
            progress=_profile_shutdown_progress(instance) if reporter is not None else None)
        require(result.returncode == 0,
                f"named profile down returned {result.returncode}; cleanup is not qualified")
    for unit in (instance.vm_unit, instance.proxy_unit,
                 instance.workspace_unit, instance.metrics_unit):
        state = SINGLETON_CI.service_state(unit)
        require(state.get("ActiveState") in ("inactive", "failed")
                and state.get("MainPID") == "0",
                f"named profile service remains active after hosted cleanup: {unit}")
    for path in runtime_evidence:
        require(SINGLETON_CI.protected_path_lstat(path) is None,
                f"named profile runtime evidence remains after hosted cleanup: {path.name}")
    print("profile_cleanup=PASS stopped=true persistent_profile_state=retained")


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


def profile_workspace_process_evidence(
        instance, workspace_path: pathlib.Path | str | None = None,
        *, unit_name: str | None = None) -> dict[str, object]:
    """Read bounded effective-unit and live-process evidence for the workspace service."""
    properties = (
        "Type,NotifyAccess,ActiveState,MainPID,ControlGroup,User,Group,RootDirectory,RootDirectoryStartOnly,"
        "SupplementaryGroups,"
        "ProtectProc,ProcSubset,PrivateDevices,ProtectKernelTunables,NoNewPrivileges,"
        "PrivateUsers,CapabilityBoundingSet,AmbientCapabilities,ProtectKernelModules,"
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
    script = r'''import errno,fcntl,json,os,pathlib,sys
pid=int(sys.argv[1]); group=sys.argv[2]; workspace=sys.argv[3]
cg=pathlib.PurePosixPath(group)
if not cg.is_absolute() or ".." in cg.parts: raise SystemExit("unsafe unit cgroup")
procs=pathlib.Path("/sys/fs/cgroup")/str(cg).lstrip("/")/"cgroup.procs"
if not procs.is_file(): raise SystemExit("unit cgroup process list unavailable")
pids=[int(x) for x in procs.read_text().split()]
if not 1 <= len(pids) <= 128: raise SystemExit("unexpected unit process count")
def proc_exposure(pid):
 views=[]
 for fd in (pathlib.Path("/proc")/str(pid)/"fd").iterdir():
  if not os.readlink(fd).endswith("/1/fd"): continue
  root=pathlib.Path(str(fd)+"/../..")
  views.append({"pids":sorted(int(item.name) for item in os.scandir(root) if item.name.isdecimal()),
                "read_only":bool(os.statvfs(root).f_flag & os.ST_RDONLY),
                "user_namespace":os.readlink(root/"1/ns/user"),
                "pid_namespace":os.readlink(root/"1/ns/pid")})
 return {"descriptor_views":views}
def record(number):
 proc=pathlib.Path("/proc")/str(number)
 status={line.split(":",1)[0]:line.split(":",1)[1].strip()
         for line in (proc/"status").read_text().splitlines() if ":" in line}
 uid=list(map(int,status["Uid"].split())); gid=list(map(int,status["Gid"].split()))
 argv=[part.decode("utf-8","replace") for part in (proc/"cmdline").read_bytes().split(b"\0") if part]
 info=os.stat(proc/"root")
 limits=next(line.split()[3:5] for line in (proc/"limits").read_text().splitlines()
             if line.startswith("Max open files"))
 namespaces={name:os.readlink(proc/"ns"/name) for name in ("user","mnt","pid","net")}
 pid_namespace_fd=os.open(proc/"ns"/"pid",os.O_RDONLY|os.O_CLOEXEC)
 try:
  owner_userns_fd=fcntl.ioctl(pid_namespace_fd,0xB701)
  try: pid_namespace_owner_userns=os.readlink(f"/proc/self/fd/{owner_userns_fd}")
  finally: os.close(owner_userns_fd)
 finally: os.close(pid_namespace_fd)
 return {"pid":number,"effective_uid":uid[1],"effective_gid":gid[1],
          "root":os.readlink(proc/"root"),"root_device":info.st_dev,
            "root_inode":info.st_ino,"argv":argv,"namespaces":namespaces,
            "pid_namespace_owner_userns":pid_namespace_owner_userns,
           "uid_map":(proc/"uid_map").read_text().split(),
           "gid_map":(proc/"gid_map").read_text().split(),
           "supplementary_groups":status.get("Groups","").split(),
            "no_new_privs":status.get("NoNewPrivs")=="1",
            "namespace_pid":int(status["NSpid"].split()[-1]),
            "capabilities":{key:int(status[key],16) for key in ("CapEff","CapPrm","CapBnd","CapAmb","CapInh")},
            "seccomp":status.get("Seccomp"),
           "max_open_files":list(map(int,limits))}
members=[]
for number in pids:
 try: members.append(record(number))
 except (OSError,KeyError,ValueError): pass
main=next((item for item in members if item["pid"]==pid),None)
daemons=[item for item in members if any(pathlib.Path(arg).name=="virtiofsd" for arg in item["argv"])]
for daemon in daemons:
 daemon["proc_exposure"]=proc_exposure(daemon["pid"])
workspace_id=None
if workspace:
 info=os.stat(workspace); workspace_id=[info.st_dev,info.st_ino]
print(json.dumps({"main":main,"virtiofsd":daemons,"workspace_identity":workspace_id,
 "host_userns":os.readlink("/proc/self/ns/user")},
 sort_keys=True,separators=(",",":")))'''
    process_result = SINGLETON_CI.bounded_diagnostic_command(
        ["/usr/bin/sudo", "-n", "/usr/bin/python3", "-I", "-c", script,
         pid_text, unit.get("ControlGroup", ""), str(workspace_path or "")])
    process_rc, process_output, process_truncated = process_result
    if process_rc or process_truncated:
        detail = SINGLETON_CI.sanitize_diagnostic_output(process_output)[-1000:]
        raise RuntimeError("live workspace process evidence is unavailable "
                           f"(exit={process_rc}, truncated={process_truncated}): {detail}")
    try:
        process = json.loads(process_output)
    except (TypeError, json.JSONDecodeError) as error:
        raise RuntimeError("live workspace process evidence is malformed") from error
    if type(process) is not dict:
        raise RuntimeError("live workspace process evidence is malformed")
    return {"unit": unit, "process": process}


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


def verify_workspace_pid_namespace_owner(daemon: dict[str, object], host_userns: object,
                                        order) -> None:
    """Assert the recipe-specific PID-namespace owner without equating recipes."""
    namespaces = daemon.get("namespaces", {})
    owner = daemon.get("pid_namespace_owner_userns")
    expected = WORKSPACE_POLICY.BOOTSTRAP_PID_NAMESPACE_OWNERS.get(order)
    if expected is WORKSPACE_POLICY.PidNamespaceOwner.MAPPED_USER_NAMESPACE:
        require(owner == namespaces.get("user"),
                "PID namespace owner is not the mapped user namespace")
        return
    require(expected is WORKSPACE_POLICY.PidNamespaceOwner.INITIAL_USER_NAMESPACE
            and owner == host_userns and owner != namespaces.get("user"),
            "PID namespace owner does not match its reviewed recipe model")


def report_workspace_order_production_baseline(*, succeeded: bool,
                                                error: BaseException | None = None) -> None:
    """Report only production evidence; candidate qualification is independent."""
    if succeeded:
        print("workspace_order_production=PASS pid_namespace_owner=mapped-userns",
              flush=True)
        return
    detail = "unavailable"
    if error is not None:
        sanitized = SINGLETON_CI.sanitize_diagnostic_output(str(error))[:300]
        detail = json.dumps({"type": type(error).__name__, "detail": sanitized},
                            sort_keys=True, separators=(",", ":"))
    print(f"workspace_order_production=FAIL error={detail}", flush=True)


def run_workspace_order_attempts(production_attempt, candidate_attempt, *,
                                 production_cleanup=None) -> None:
    """Run candidate independently, retaining either attempt's failure evidence."""
    production_error = None
    production_snapshot = None
    outcomes = []
    begin_profile_qualification_attempt(None, "profile_workspace_production_attempt")
    try:
        production_attempt()
    except BaseException as error:
        production_error = error
        production_snapshot = capture_qualification_failure_snapshot(
            "production", error)
        _attach_qualification_failure_snapshots(error, [production_snapshot])
        outcomes.append("workspace_order_production=FAIL")
        report_workspace_order_production_baseline(succeeded=False, error=error)
        if not isinstance(error, Exception):
            outcomes.append("workspace_order_candidate=NOT_EXERCISED reason=production-interrupted")
            cleanup_error = None
            cleanup_snapshot = None
            if production_cleanup is not None:
                try:
                    production_cleanup()
                except BaseException as cleanup_failure:
                    cleanup_error = cleanup_failure
                    cleanup_snapshot = capture_qualification_failure_snapshot(
                        "cleanup", cleanup_failure)
                    outcomes.append("workspace_order_production_cleanup=FAIL")
                else:
                    outcomes.append("workspace_order_production_cleanup=PASS")
            snapshots = [production_snapshot]
            if cleanup_snapshot is not None:
                snapshots.append(cleanup_snapshot)
            _attach_qualification_failure_snapshots(error, snapshots)
            try:
                setattr(error, "_profile_qualification_outcomes", outcomes)
            except (AttributeError, TypeError):
                pass
            raise error
    else:
        outcomes.append("workspace_order_production=PASS")
        report_workspace_order_production_baseline(succeeded=True)

    candidate_error = None
    candidate_snapshots = []
    begin_profile_qualification_attempt(
        None, "profile_workspace_candidate_order_attempt")
    try:
        candidate_attempt()
    except BaseException as error:
        candidate_error = error
        candidate_snapshots = _qualification_failure_snapshots(error)
        if not candidate_snapshots:
            candidate_snapshots.append(capture_qualification_failure_snapshot(
                "candidate", error))
        outcomes.append("workspace_order_candidate=FAIL")
        cleanup_result = next((snapshot.get("cleanup_result")
                               for snapshot in reversed(candidate_snapshots)
                               if isinstance(snapshot.get("cleanup_result"), str)), None)
        if cleanup_result in ("PASS", "FAIL"):
            outcomes.append(f"workspace_order_candidate_cleanup={cleanup_result}")
        if not isinstance(error, Exception) and production_cleanup is not None:
            try:
                production_cleanup()
            except BaseException as cleanup_failure:
                cleanup_snapshot = capture_qualification_failure_snapshot(
                    "cleanup", cleanup_failure)
                candidate_snapshots.append(cleanup_snapshot)
                outcomes.append("workspace_order_production_cleanup=FAIL")
            else:
                outcomes.append("workspace_order_production_cleanup=PASS")
        _attach_qualification_failure_snapshots(error, candidate_snapshots)
    else:
        outcomes.extend(("workspace_order_candidate=PASS", "workspace_order_candidate_cleanup=PASS"))

    failures = []
    for label, error in (("production", production_error), ("candidate", candidate_error)):
        if error is None:
            continue
        detail = SINGLETON_CI.sanitize_diagnostic_output(str(error))[:500]
        failures.append(f"{label}={type(error).__name__}:{detail}")
    if failures:
        snapshots = ([production_snapshot] if production_snapshot is not None else [])
        snapshots.extend(candidate_snapshots)
        cancellation = next((error for error in (candidate_error,)
                             if error is not None and not isinstance(error, Exception)), None)
        if cancellation is not None:
            _attach_qualification_failure_snapshots(cancellation, snapshots)
            try:
                setattr(cancellation, "_profile_qualification_outcomes", outcomes)
            except (AttributeError, TypeError):
                pass
            raise cancellation
        failure = RuntimeError("workspace-order qualification failed: " + "; ".join(failures))
        _attach_qualification_failure_snapshots(failure, snapshots)
        try:
            setattr(failure, "_profile_qualification_outcomes", outcomes)
        except (AttributeError, TypeError):
            pass
        raise failure from (production_error or candidate_error)


def _workspace_assignment_snapshot(instance) -> tuple[str, tuple[int, int]]:
    """Capture the protected ready mapping and its exact assigned workspace record."""
    mapping_path = CONTROL.MAPPING_ROOT / instance.name / "profile.json"
    info = SINGLETON_CI.protected_path_lstat(mapping_path)
    require(info is not None and stat.S_ISREG(info["mode"])
            and info["uid"] == 0 and info["gid"] == 0
            and stat.S_IMODE(info["mode"]) == 0o600 and info["nlink"] == 1
            and type(info.get("device")) is int and type(info.get("inode")) is int,
            "candidate-order protected profile mapping is unavailable or unsafe")
    try:
        mapping = json.loads(SINGLETON_CI.protected_file_bytes(mapping_path, limit=1024 * 1024))
    except (OSError, RuntimeError, TypeError, ValueError, json.JSONDecodeError) as error:
        raise RuntimeError("candidate-order protected profile mapping is malformed") from error
    assignment = mapping.get("workspace") if isinstance(mapping, dict) else None
    runtime = mapping.get("runtime") if isinstance(mapping, dict) else None
    require(isinstance(mapping, dict) and mapping.get("state") == "ready"
            and isinstance(runtime, dict) and runtime.get("sha") == instance.runtime_sha
            and isinstance(assignment, dict)
            and assignment.get("path") == instance.workspace_path
            and assignment.get("device") == instance.workspace_device
            and assignment.get("inode") == instance.workspace_inode
            and type(assignment.get("device")) is int
            and type(assignment.get("inode")) is int,
            "candidate-order protected workspace assignment differs from the verified profile")
    return (json.dumps(assignment, sort_keys=True, separators=(",", ":")),
            (info["device"], info["inode"]))


def _require_workspace_assignment_snapshot(instance,
                                           expected: tuple[str, tuple[int, int]]) -> None:
    require(_workspace_assignment_snapshot(instance) == expected,
            "candidate-order protected workspace assignment changed during qualification")


def _capture_workspace_unit_cgroup(unit: str, *, phase: str) -> tuple[str, dict[str, object]]:
    """Capture one exact service cgroup identity before stopping that service."""
    expected_group = "/system.slice/" + unit
    result = run(["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "show", "--no-pager",
                  "--property=ControlGroup", "--value", unit],
                 timeout=15, capture_diagnostics=True,
                 diagnostic_stage=phase + "_cgroup_capture")
    control_group = result.stdout.strip()
    require(control_group in ("", expected_group),
            "preserving workspace service with an unexpected cgroup path")
    captured_group = control_group or expected_group
    capture = run(["/usr/bin/sudo", "-n", "/usr/bin/python3", "-I", "-c",
                   _CANDIDATE_CGROUP_CLEANUP_CHECK,
                   str(REPO / "lib/vm/system-vm-workspace.py"), "capture", captured_group, "{}"],
                  timeout=15, capture_diagnostics=True,
                  diagnostic_stage=phase + "_cgroup_identity_capture")
    try:
        identity = json.loads(capture.stdout)
    except (TypeError, json.JSONDecodeError) as error:
        raise RuntimeError("workspace service cgroup identity capture is malformed") from error
    require(isinstance(identity, dict) and set(identity) == {"identity"}
            and (identity["identity"] is None
                 or (isinstance(identity["identity"], list)
                     and len(identity["identity"]) == 2
                     and all(type(value) is int for value in identity["identity"])
                     and identity["identity"][0] >= 0 and identity["identity"][1] > 0)),
            "workspace service cgroup identity capture is invalid")
    return captured_group, identity


def _verify_workspace_unit_cgroup(*, phase: str, group: str,
                                  identity: dict[str, object]) -> None:
    run(["/usr/bin/sudo", "-n", "/usr/bin/python3", "-I", "-c",
         _CANDIDATE_CGROUP_CLEANUP_CHECK,
         str(REPO / "lib/vm/system-vm-workspace.py"), "verify", group,
         json.dumps(identity, sort_keys=True, separators=(",", ":"))],
        timeout=15, capture_diagnostics=True,
        diagnostic_stage=phase + "_cgroup_identity_verify")


def _require_qemu_stopped(instance) -> None:
    state = SINGLETON_CI.service_state(instance.vm_unit)
    require(state.get("ActiveState") in ("inactive", "failed")
            and state.get("MainPID") == "0",
            "candidate-order isolation requires QEMU to remain stopped")


def cleanup_interrupted_production_workspace(instance) -> None:
    """Boundedly stop and verify production after cancellation before candidate work."""
    global PROFILE_QUALIFICATION_PHASE
    phase = "profile_workspace_production_interruption_cleanup"
    begin_profile_qualification_attempt(
        instance.workspace_unit, phase, diagnostic_unit=instance.workspace_unit)
    _require_qemu_stopped(instance)
    group, identity = _capture_workspace_unit_cgroup(instance.workspace_unit, phase=phase)
    PROFILE_QUALIFICATION_PHASE = phase + "_stop"
    run(["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "stop", instance.workspace_unit],
        timeout=45, check=False, capture_diagnostics=True,
        diagnostic_stage=PROFILE_QUALIFICATION_PHASE)
    state = SINGLETON_CI.service_state(instance.workspace_unit)
    require(state.get("ActiveState") in ("inactive", "failed")
            and state.get("MainPID") == "0",
            "production workspace unit did not stop after qualification interruption")
    _verify_workspace_unit_cgroup(phase=phase, group=group, identity=identity)
    _require_qemu_stopped(instance)


def _prepare_candidate_order_isolation(instance, workspace: pathlib.Path,
                                       assignment_snapshot) -> None:
    """Revoke production holders and prove the shared export is safe to reuse."""
    global PROFILE_QUALIFICATION_PHASE
    phase = "profile_workspace_candidate_order_production"
    _require_qemu_stopped(instance)
    _require_workspace_assignment_snapshot(instance, assignment_snapshot)
    group, identity = _capture_workspace_unit_cgroup(instance.workspace_unit, phase=phase)
    PROFILE_QUALIFICATION_PHASE = phase + "_stop"
    run(["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "stop", instance.workspace_unit],
        timeout=45, check=False, capture_diagnostics=True,
        diagnostic_stage=PROFILE_QUALIFICATION_PHASE)
    state = SINGLETON_CI.service_state(instance.workspace_unit)
    require(state.get("ActiveState") in ("inactive", "failed")
            and state.get("MainPID") == "0",
            "production workspace unit did not stop before candidate-order coverage")
    _verify_workspace_unit_cgroup(phase=phase, group=group, identity=identity)
    _require_qemu_stopped(instance)

    # The installed control path independently checks every profile consumer,
    # pending jobs, cgroup descendants and bound ports before stale socket
    # cleanup. Re-prepare the same mapping; never assign or remove unknown data.
    PROFILE_QUALIFICATION_PHASE = phase + "_holders"
    prepare_profile_workspace_for_unit_only(instance, workspace, REPO)
    _require_workspace_assignment_snapshot(instance, assignment_snapshot)
    _require_qemu_stopped(instance)
    final_state = SINGLETON_CI.service_state(instance.workspace_unit)
    require(final_state.get("ActiveState") in ("inactive", "failed")
            and final_state.get("MainPID") == "0",
            "production workspace restarted while establishing candidate isolation")
    for path in (instance.workspace_socket, pathlib.Path(str(instance.workspace_socket) + ".pid")):
        require(SINGLETON_CI.protected_path_lstat(path) is None,
                f"candidate-order isolation left workspace socket evidence: {path.name}")


def verify_profile_workspace_service(
        instance, owner_uid: int, workspace_path: pathlib.Path, *,
        bootstrap_order=WORKSPACE_POLICY.BootstrapOrder.PRODUCTION,
        unit_name: str | None = None) -> dict[str, object]:
    if not isinstance(bootstrap_order, WORKSPACE_POLICY.BootstrapOrder):
        bootstrap_order = WORKSPACE_POLICY.BootstrapOrder(bootstrap_order)
    unit_name = unit_name or instance.workspace_unit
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
            and unit.get("NoNewPrivileges") == "yes"
            and unit.get("RestrictSUIDSGID") == "yes"
            and unit.get("LockPersonality") == "yes"
            and unit.get("RestrictAddressFamilies", "").split() == ["AF_UNIX"]
            and unit.get("DevicePolicy") == "closed"
            and unit.get("DeviceAllow", "").split() == ["/dev/null", "r"]
            and unit.get("UMask") == "0007",
            "workspace unit effective hardening differs from the fixed unit")
    require(unit.get("PrivateUsers") in ("no", "false")
            and set(unit.get("CapabilityBoundingSet", "").upper().split())
            == EXPECTED_BOOTSTRAP_CAPS
            and not unit.get("AmbientCapabilities", "").split(),
            "workspace bootstrap capability/PrivateUsers policy differs from its renderer")
    if bootstrap_order is WORKSPACE_POLICY.BootstrapOrder.PRODUCTION:
        require("service workspace " in unit.get("ExecStart", "")
                and "service workspace-socket-ready " in unit.get("ExecStartPost", ""),
                "effective production workspace invocation bypasses its shared bootstrap")
    else:
        require("service workspace-candidate " in unit.get("ExecStart", "")
                and "service workspace-candidate-ready " in unit.get("ExecStartPost", ""),
                "effective candidate workspace invocation bypasses its fixed recipe")
    require("virtiofsd" not in unit.get("ExecStart", ""),
            "effective workspace unit bypasses the shared virtiofsd bootstrap")
    actual_binds = set(unit.get("BindPaths", "").split())
    expected_binds = {
        f"{workspace_path}:/workspace:rbind",
        f"{instance.workspace_runtime}:/run/profile:rbind",
    }
    require(actual_binds == expected_binds,
            "effective workspace bind sources differ from the verified profile assignment")
    runtime_directory = unit_name.removesuffix(".service") + "-staging"
    expected_read_write_paths = {
        "/workspace", "/run/profile", f"/run/{runtime_directory}",
        str(CONTROL.CODE_LOCK), str(CONTROL.CONTROL_LOCK_ROOT),
    }
    expected_runtime_mode = (
        "0711" if bootstrap_order is WORKSPACE_POLICY.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE
        else "0700")
    require(unit.get("RuntimeDirectory", "").split() == [runtime_directory]
            and unit.get("RuntimeDirectoryMode") == expected_runtime_mode
            and set(unit.get("ReadWritePaths", "").split()) == expected_read_write_paths,
            "effective workspace staging/read-write policy differs from its fixed unit")
    workspace_identity = processes.get("workspace_identity")
    daemons = processes.get("virtiofsd", [])
    require(isinstance(workspace_identity, list) and len(workspace_identity) == 2,
            "assigned workspace identity is unavailable to process qualification")
    daemon = next((process for process in daemons
                   if [process.get("root_device"), process.get("root_inode")]
                   == workspace_identity), None)
    require(daemon is not None,
            "live virtiofsd process root differs from the assigned workspace identity")
    service = pwd.getpwnam(instance.workspace_user)
    require(daemon.get("effective_uid") == service.pw_uid
            and daemon.get("effective_gid") == service.pw_gid
            and daemon.get("namespace_pid") == 1 and str(daemon.get("pid")) == unit.get("MainPID")
            and processes.get("main", {}).get("pid") == daemon.get("pid"),
            "live virtiofsd is not the dedicated mapped PID1/MainPID")
    argv = daemon.get("argv", [])
    require(argv == WORKSPACE_POLICY.build_virtiofsd_argv(),
            "live virtiofsd invocation differs from the shared FD/chroot policy")
    namespaces = daemon.get("namespaces", {})
    require(set(namespaces) == {"user", "mnt", "pid", "net"}
            and all(value != os.readlink(f"/proc/self/ns/{name}")
                    for name, value in namespaces.items()),
            "live virtiofsd did not enter its user, mount, PID, and network namespaces")
    verify_workspace_pid_namespace_owner(
        daemon, processes.get("host_userns"), bootstrap_order)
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
    proc_exposure = verify_profile_workspace_proc_exposure(daemon.get("proc_exposure"))
    view = proc_exposure["descriptor_views"][0]
    require(view.get("user_namespace") == namespaces["user"]
            and view.get("pid_namespace") == namespaces["pid"],
            "retained proc descriptor is not tied to this daemon's namespaces")
    socket_metadata = profile_workspace_socket_evidence(instance)
    vm_gid = pwd.getpwnam(instance.vm_user).pw_gid
    for label, expected_type, expected_uid, expected_gid, expected_mode in (
        ("directory", "directory", owner_uid, vm_gid, "2710"),
        ("socket", "socket", owner_uid, vm_gid, "0660"),
    ):
        item = socket_metadata.get(label)
        require(isinstance(item, dict)
                and item.get("type") == expected_type
                and item.get("uid") == expected_uid
                and item.get("gid") == expected_gid
                and item.get("permissions") == expected_mode,
                f"workspace {label} metadata differs from its fixed identity: {item}")
    pid_file = socket_metadata.get("pid_file")
    require(pid_file is None, "FD-based workspace daemon unexpectedly created a PID sidecar")
    return {**evidence, "proc_exposure": proc_exposure,
            "socket_metadata": socket_metadata}


def verify_profile_workspace_proc_exposure(proc: object) -> dict:
    """The retained proc descriptor must reference only a fresh read-only PID1 procfs."""
    require(type(proc) is dict,
            f"live workspace proc exposure evidence is malformed: {proc}")
    views = proc.get("descriptor_views")
    require(isinstance(views, list) and len(views) == 1
            and views[0].get("pids") == [1] and views[0].get("read_only") is True,
            f"live workspace retained proc descriptor reveals other processes or is writable: {proc}")
    return proc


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


def prepare_workspace_diagnostic_profile(instance, workspace: pathlib.Path,
                                         sha: str) -> None:
    """Assign a ready profile for the opt-in diagnostic without starting services."""
    prepare_profile_workspace_for_unit_only(instance, workspace, REPO)
    mapping, assigned = load_qualification_instance(instance.name, instance.owner_uid, sha)
    assignment = mapping.get("workspace")
    require(mapping.get("state") == "ready" and mapping.get("transaction") is None
            and isinstance(assignment, dict) and assignment.get("path") == str(workspace)
            and assigned.workspace_path == workspace,
            "diagnostic profile did not retain its exact ready workspace assignment")
    verify_profile_runtime_checkpoint("before-workspace-unit-start", sha)
    for unit in CONTROL._profile_unit_names(assigned):
        state = SINGLETON_CI.service_state(unit)
        require(state.get("ActiveState") == "inactive" and state.get("MainPID") == "0"
                and not CONTROL._unit_has_pending_job(unit),
                "diagnostic profile preparation unexpectedly started a production service")
    print("workspace_diagnostic_profile=READY "
          f"profile={assigned.name} runtime_sha={sha} "
          f"workspace_unit={assigned.workspace_unit} "
          "production_workspace_started=false qemu_started=false", flush=True)


_CANDIDATE_UNIT_INSTALLER = r'''import base64,hashlib,json,os,pathlib,re,secrets,stat,sys
STAGE_SUFFIX=".install-stage"
UNIT_TEMP="unit.tmp"
RECEIPT_TEMP_RE=re.compile(r"receipt\.[0-9a-f]{32}\.tmp\Z")
def install_candidate_unit(path,payload,*,owner_uid=0,owner_gid=0,
                           receipt_uid=None,receipt_gid=None,failure_hook=None):
 path=pathlib.Path(path); payload=bytes(payload); name=path.name
 if receipt_uid is None: receipt_uid=owner_uid
 if receipt_gid is None: receipt_gid=owner_gid
 if not re.fullmatch(r"[A-Za-z0-9_.@:-]{1,180}",name):
  raise ValueError("candidate unit basename is invalid")
 parent=-1; stage=-1; unit_fd=-1; receipt_fd=-1
 stage_name="."+name+STAGE_SUFFIX; receipt_name="."+name+".owner"
 receipt_temp=None; unit_identity=None; receipt_identity=None
 expected_hash=hashlib.sha256(payload).hexdigest()
 def failpoint(stage_name):
  if failure_hook is not None: failure_hook(stage_name)
 def stat_at(directory,entry):
  try: return os.stat(entry,dir_fd=directory,follow_symlinks=False)
  except FileNotFoundError: return None
 def safe_directory(info,uid,gid,mode):
  return (stat.S_ISDIR(info.st_mode) and info.st_uid==uid and info.st_gid==gid
          and stat.S_IMODE(info.st_mode)==mode and info.st_nlink==2)
 def read_all(fd,limit):
  result=bytearray()
  while len(result)<=limit:
   block=os.read(fd,min(4096,limit+1-len(result)))
   if not block: break
   result.extend(block)
  return bytes(result)
 def write_all(fd,data,stage_name,chunk_size):
  view=memoryview(data)
  while view:
   failpoint(stage_name)
   count=os.write(fd,view[:chunk_size])
   if count<=0: raise OSError("candidate unit write made no progress")
   view=view[count:]
   os.fsync(fd)
   failpoint(stage_name+"-after-write")
 def verify_file(directory,entry,identity,content,uid,gid,mode,links):
  info=stat_at(directory,entry)
  if (info is None or (info.st_dev,info.st_ino)!=identity
      or not stat.S_ISREG(info.st_mode) or info.st_uid!=uid or info.st_gid!=gid
      or stat.S_IMODE(info.st_mode)!=mode or info.st_nlink!=links
      or info.st_size!=len(content)):
   raise OSError("candidate unit staged artifact metadata differs")
  fd=os.open(entry,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=directory)
  try:
   opened=os.fstat(fd); data=read_all(fd,len(content))
   if ((opened.st_dev,opened.st_ino)!=identity or opened.st_uid!=uid
       or opened.st_gid!=gid or stat.S_IMODE(opened.st_mode)!=mode
       or opened.st_nlink!=links or opened.st_size!=len(content) or data!=content):
    raise OSError("candidate unit staged artifact readback differs")
  finally: os.close(fd)
  current=stat_at(directory,entry)
  if (current is None or (current.st_dev,current.st_ino)!=identity
      or current.st_uid!=uid or current.st_gid!=gid
      or stat.S_IMODE(current.st_mode)!=mode or current.st_nlink!=links
      or current.st_size!=len(content)):
   raise OSError("candidate unit staged artifact changed during validation")
  return info
 def cleanup_owned_stage(receipt_bytes):
  nonlocal stage
  # Deliberately no rollback: on failure the next always-run cleanup validates
  # the deterministic private stage and recovers only these exact hard links.
  final_unit=stat_at(parent,name); staged_unit=stat_at(stage,UNIT_TEMP)
  if (final_unit is None or staged_unit is None
      or (final_unit.st_dev,final_unit.st_ino)!=unit_identity
      or (staged_unit.st_dev,staged_unit.st_ino)!=unit_identity
      or final_unit.st_nlink!=2 or staged_unit.st_nlink!=2):
   raise OSError("candidate unit links changed before stage cleanup")
  verify_file(stage,UNIT_TEMP,unit_identity,payload,owner_uid,owner_gid,0o644,2)
  os.unlink(UNIT_TEMP,dir_fd=stage)
  os.fsync(stage); os.fsync(parent)
  failpoint("stage-cleanup-after-unit-temp")
  final_receipt=stat_at(parent,receipt_name); staged_receipt=stat_at(stage,receipt_temp)
  if (final_receipt is None or staged_receipt is None
      or (final_receipt.st_dev,final_receipt.st_ino)!=receipt_identity
      or (staged_receipt.st_dev,staged_receipt.st_ino)!=receipt_identity
      or final_receipt.st_nlink!=2 or staged_receipt.st_nlink!=2):
   raise OSError("candidate receipt links changed before stage cleanup")
  verify_file(stage,receipt_temp,receipt_identity,receipt_bytes,receipt_uid,receipt_gid,0o600,2)
  os.unlink(receipt_temp,dir_fd=stage)
  os.fsync(stage); os.fsync(parent)
  failpoint("stage-cleanup-after-receipt-temp")
  if os.listdir(stage): raise OSError("candidate unit private stage is not empty")
  failpoint("stage-cleanup")
  stage_info=os.fstat(stage); path_info=stat_at(parent,stage_name)
  if (path_info is None or (path_info.st_dev,path_info.st_ino)
      !=(stage_info.st_dev,stage_info.st_ino) or not safe_directory(path_info,owner_uid,owner_gid,0o700)):
   raise OSError("candidate unit private stage changed before removal")
  stage_fd=stage; stage=-1; os.close(stage_fd)
  os.rmdir(stage_name,dir_fd=parent); os.fsync(parent)
  failpoint("stage-removed")
 try:
  parent=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
  parent_info=os.fstat(parent)
  if (not stat.S_ISDIR(parent_info.st_mode) or parent_info.st_uid!=owner_uid
      or parent_info.st_gid!=owner_gid or stat.S_IMODE(parent_info.st_mode)&0o022):
   raise PermissionError("candidate unit parent is not a protected directory")
  if any(stat_at(parent,entry) is not None for entry in (name,receipt_name,stage_name)):
   raise FileExistsError("candidate unit, receipt, or private stage already exists")
  old_umask=os.umask(0)
  try: os.mkdir(stage_name,0o700,dir_fd=parent)
  finally: os.umask(old_umask)
  stage=os.open(stage_name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,
                dir_fd=parent)
  stage_info=os.fstat(stage); path_info=stat_at(parent,stage_name)
  if (not safe_directory(stage_info,owner_uid,owner_gid,0o700)
      or (stage_info.st_dev,stage_info.st_ino)!=(path_info.st_dev,path_info.st_ino)
      or stage_info.st_dev!=parent_info.st_dev):
   raise PermissionError("candidate unit private stage metadata differs")
  os.fsync(parent)
  failpoint("stage-created")
  unit_fd=os.open(UNIT_TEMP,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,
                  0o600,dir_fd=stage)
  unit_info=os.fstat(unit_fd); unit_identity=(unit_info.st_dev,unit_info.st_ino)
  if (not stat.S_ISREG(unit_info.st_mode) or unit_info.st_uid!=owner_uid
      or unit_info.st_gid!=owner_gid or stat.S_IMODE(unit_info.st_mode)!=0o600
      or unit_info.st_nlink!=1 or unit_info.st_size!=0):
   raise OSError("candidate unit temporary metadata differs")
  os.fsync(stage)
  failpoint("unit-temp-created")
  write_all(unit_fd,payload,"unit-write",4096)
  os.fchown(unit_fd,owner_uid,owner_gid); os.fchmod(unit_fd,0o644)
  os.fsync(unit_fd)
  os.lseek(unit_fd,0,os.SEEK_SET)
  if read_all(unit_fd,len(payload))!=payload:
   raise OSError("candidate unit temporary readback differs")
  unit_info=os.fstat(unit_fd)
  if (not stat.S_ISREG(unit_info.st_mode) or unit_info.st_uid!=owner_uid
      or unit_info.st_gid!=owner_gid or stat.S_IMODE(unit_info.st_mode)!=0o644
      or unit_info.st_nlink!=1 or unit_info.st_size!=len(payload)
      or (unit_info.st_dev,unit_info.st_ino)!=unit_identity):
   raise OSError("candidate unit temporary metadata differs")
  os.fsync(stage)
  failpoint("unit-temp-fsynced")
  os.close(unit_fd); unit_fd=-1
  os.link(UNIT_TEMP,name,src_dir_fd=stage,dst_dir_fd=parent,follow_symlinks=False)
  verify_file(stage,UNIT_TEMP,unit_identity,payload,owner_uid,owner_gid,0o644,2)
  verify_file(parent,name,unit_identity,payload,owner_uid,owner_gid,0o644,2)
  os.fsync(stage); os.fsync(parent)
  failpoint("unit-final-linked")
  receipt_temp="receipt."+secrets.token_hex(16)+".tmp"
  receipt_fd=os.open(receipt_temp,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,
                     0o600,dir_fd=stage)
  receipt_info=os.fstat(receipt_fd); receipt_identity=(receipt_info.st_dev,receipt_info.st_ino)
  if (not stat.S_ISREG(receipt_info.st_mode) or receipt_info.st_uid!=receipt_uid
      or receipt_info.st_gid!=receipt_gid or stat.S_IMODE(receipt_info.st_mode)!=0o600
      or receipt_info.st_nlink!=1 or receipt_info.st_size!=0):
   raise OSError("candidate receipt temporary metadata differs")
  record={"version":2,"unit":name,"device":unit_identity[0],"inode":unit_identity[1],
          "sha256":expected_hash}
  receipt_bytes=(json.dumps(record,sort_keys=True,separators=(",",":"))+"\n").encode("ascii")
  os.fsync(stage)
  failpoint("receipt-temp-created")
  write_all(receipt_fd,receipt_bytes,"receipt-write",32)
  os.fchown(receipt_fd,receipt_uid,receipt_gid); os.fchmod(receipt_fd,0o600)
  os.fsync(receipt_fd)
  os.lseek(receipt_fd,0,os.SEEK_SET)
  if read_all(receipt_fd,len(receipt_bytes))!=receipt_bytes:
   raise OSError("candidate ownership receipt readback differs")
  receipt_info=os.fstat(receipt_fd)
  if (not stat.S_ISREG(receipt_info.st_mode) or receipt_info.st_uid!=receipt_uid
      or receipt_info.st_gid!=receipt_gid or stat.S_IMODE(receipt_info.st_mode)!=0o600
      or receipt_info.st_nlink!=1 or receipt_info.st_size!=len(receipt_bytes)
      or (receipt_info.st_dev,receipt_info.st_ino)!=receipt_identity):
   raise OSError("candidate ownership receipt metadata differs")
  os.fsync(stage)
  failpoint("receipt-temp-fsynced")
  os.close(receipt_fd); receipt_fd=-1
  os.link(receipt_temp,receipt_name,src_dir_fd=stage,dst_dir_fd=parent,follow_symlinks=False)
  verify_file(stage,receipt_temp,receipt_identity,receipt_bytes,receipt_uid,receipt_gid,0o600,2)
  verify_file(parent,receipt_name,receipt_identity,receipt_bytes,receipt_uid,receipt_gid,0o600,2)
  os.fsync(stage); os.fsync(parent)
  failpoint("receipt-final-linked")
  owner=record|{"receipt_device":receipt_identity[0],"receipt_inode":receipt_identity[1]}
  cleanup_owned_stage(receipt_bytes)
  return owner
 finally:
  for fd in (unit_fd,receipt_fd,stage,parent):
   if fd>=0:
    try: os.close(fd)
    except OSError: pass
if __name__=="__main__":
 path=pathlib.Path(sys.argv[1]); payload=base64.b64decode(sys.argv[2],validate=True)
 print(json.dumps(install_candidate_unit(path,payload),sort_keys=True,separators=(",",":")),flush=True)
'''


_CANDIDATE_UNIT_REMOVER = r'''import base64,hashlib,json,os,pathlib,re,stat,subprocess,sys
STAGE_SUFFIX=".install-stage"
UNIT_TEMP="unit.tmp"
RECEIPT_TEMP_RE=re.compile(r"receipt\.[0-9a-f]{32}\.tmp\Z")
RELOAD_MARKER="reload.required"
RELOAD_MARKER_TEMP="reload.required.tmp"

def recover_reload_marker(path,*,owner_uid=os.geteuid(),owner_gid=os.getegid()):
 path=pathlib.Path(path); name=path.name
 stage_name="."+name+STAGE_SUFFIX; receipt_name="."+name+".owner"
 parent=-1; stage=-1
 def stat_at(directory,entry):
  try: return os.stat(entry,dir_fd=directory,follow_symlinks=False)
  except FileNotFoundError: return None
 def safe_parent(info):
  return (stat.S_ISDIR(info.st_mode) and info.st_uid==owner_uid and info.st_gid==owner_gid
          and not (stat.S_IMODE(info.st_mode)&0o022))
 def safe_stage(info):
  return (stat.S_ISDIR(info.st_mode) and info.st_uid==owner_uid and info.st_gid==owner_gid
          and stat.S_IMODE(info.st_mode)==0o700 and info.st_nlink==2)
 def read_marker(directory,entry,*,identity=None,links):
  info=stat_at(directory,entry)
  if info is None: return None,None
  if (not stat.S_ISREG(info.st_mode) or info.st_uid!=owner_uid or info.st_gid!=owner_gid
      or stat.S_IMODE(info.st_mode)!=0o600 or info.st_nlink not in links
      or info.st_size>4096 or (identity is not None
       and (info.st_dev,info.st_ino)!=identity)):
   raise SystemExit("preserving changed candidate reload marker metadata")
  fd=os.open(entry,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=directory)
  try:
   opened=os.fstat(fd); content=bytearray()
   while len(content)<=4096:
    block=os.read(fd,min(1024,4097-len(content)))
    if not block: break
    content.extend(block)
   raw=bytes(content)
   if ((opened.st_dev,opened.st_ino)!=(info.st_dev,info.st_ino)
       or opened.st_uid!=owner_uid or opened.st_gid!=owner_gid
       or stat.S_IMODE(opened.st_mode)!=0o600 or opened.st_nlink!=info.st_nlink
       or opened.st_size!=info.st_size or len(raw)!=opened.st_size):
    raise SystemExit("candidate reload marker changed during validation")
  finally: os.close(fd)
  current=stat_at(directory,entry)
  if (current is None or (current.st_dev,current.st_ino)!=(info.st_dev,info.st_ino)
      or current.st_uid!=owner_uid or current.st_gid!=owner_gid
      or stat.S_IMODE(current.st_mode)!=0o600 or current.st_nlink!=info.st_nlink
      or current.st_size!=info.st_size):
   raise SystemExit("candidate reload marker changed during validation")
  expected=(json.dumps({"version":1,"action":"daemon-reload","unit":name},
                       sort_keys=True,separators=(",",":"))+"\n").encode("ascii")
  if raw!=expected:
   raise SystemExit("candidate reload marker identity or contents are malformed")
  return info,raw
 try:
  parent=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
  if not safe_parent(os.fstat(parent)):
   raise SystemExit("candidate unit parent directory is not protected")
  stage_info=stat_at(parent,stage_name)
  if stage_info is None: return False
  if not safe_stage(stage_info):
   raise SystemExit("preserving changed candidate workspace private stage")
  stage=os.open(stage_name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,
                dir_fd=parent)
  opened_stage=os.fstat(stage)
  if ((opened_stage.st_dev,opened_stage.st_ino)!=(stage_info.st_dev,stage_info.st_ino)
      or not safe_stage(opened_stage) or opened_stage.st_dev!=os.fstat(parent).st_dev):
   raise SystemExit("candidate unit private stage identity changed")
  entries=set(os.listdir(stage))
  marker_info,marker_data=read_marker(stage,RELOAD_MARKER,links=(1,2))
  if marker_info is None: return False
  receipt_temps=[entry for entry in entries if RECEIPT_TEMP_RE.fullmatch(entry)]
  if (any(entry not in (UNIT_TEMP,RELOAD_MARKER,RELOAD_MARKER_TEMP)
          and not RECEIPT_TEMP_RE.fullmatch(entry) for entry in entries)
      or len(receipt_temps)>1):
   raise SystemExit("preserving unknown candidate reload recovery stage entry")
  temp_info,temp_data=read_marker(stage,RELOAD_MARKER_TEMP,
                                  identity=(marker_info.st_dev,marker_info.st_ino),links=(2,))
  if temp_info is None:
   if marker_info.st_nlink!=1:
    raise SystemExit("preserving unexpected candidate reload recovery stage")
  else:
   if marker_info.st_nlink!=2 or temp_data!=marker_data:
    raise SystemExit("preserving changed candidate reload marker link")
  if (stat_at(parent,name) is not None or stat_at(parent,receipt_name) is not None
      or UNIT_TEMP in entries or receipt_temps):
   return False
  if temp_info is not None:
   current=stat_at(stage,RELOAD_MARKER_TEMP)
   if (current is None or (current.st_dev,current.st_ino)!=(temp_info.st_dev,temp_info.st_ino)
       or current.st_nlink!=2):
    raise SystemExit("candidate reload marker temporary link changed")
   os.unlink(RELOAD_MARKER_TEMP,dir_fd=stage); os.fsync(stage)
  marker_info,marker_data=read_marker(stage,RELOAD_MARKER,links=(1,))
  if marker_info is None or set(os.listdir(stage))!={RELOAD_MARKER}:
   raise SystemExit("candidate reload marker disappeared before retry")
  subprocess.run(["/usr/bin/systemctl","daemon-reload"],check=True,
   stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
  current_stage=stat_at(parent,stage_name); opened=os.fstat(stage)
  if (current_stage is None or (current_stage.st_dev,current_stage.st_ino)
      !=(opened.st_dev,opened.st_ino) or not safe_stage(current_stage)):
   raise SystemExit("candidate reload recovery stage changed after daemon-reload")
  current_marker,current_data=read_marker(stage,RELOAD_MARKER,
                                         identity=(marker_info.st_dev,marker_info.st_ino),links=(1,))
  if current_marker is None or current_data!=marker_data:
   raise SystemExit("candidate reload marker changed after daemon-reload")
  os.unlink(RELOAD_MARKER,dir_fd=stage); os.fsync(stage)
  if os.listdir(stage):
   raise SystemExit("preserving unexpected candidate reload recovery stage contents")
  os.close(stage); stage=-1
  os.rmdir(stage_name,dir_fd=parent); os.fsync(parent)
  return True
 finally:
  for fd in (stage,parent):
   if fd>=0:
    try: os.close(fd)
    except OSError: pass

def remove_candidate_unit(path,payload,owner,receipt_identity,*,owner_uid=os.geteuid(),
                          owner_gid=os.getegid(),
                          receipt_uid=os.geteuid(),receipt_gid=os.getegid(),recovery_only=False):
 path=pathlib.Path(path); payload=bytes(payload); name=path.name
 stage_name="."+name+STAGE_SUFFIX; receipt_name="."+name+".owner"
 if type(owner) is not dict: raise SystemExit("candidate unit owner record is malformed")
 owner_record={key:owner.get(key) for key in ("version","unit","device","inode","sha256")}
 owner_present=bool(owner)
 parent=-1; stage=-1
 def stat_at(directory,entry):
  try: return os.stat(entry,dir_fd=directory,follow_symlinks=False)
  except FileNotFoundError: return None
 def safe_parent(info):
  return (stat.S_ISDIR(info.st_mode) and info.st_uid==owner_uid and info.st_gid==owner_gid
          and not (stat.S_IMODE(info.st_mode)&0o022))
 def safe_stage(info):
  return (stat.S_ISDIR(info.st_mode) and info.st_uid==owner_uid and info.st_gid==owner_gid
          and stat.S_IMODE(info.st_mode)==0o700 and info.st_nlink==2)
 def read_fd(fd,limit):
  result=bytearray()
  while len(result)<=limit:
   block=os.read(fd,min(4096,limit+1-len(result)))
   if not block: break
   result.extend(block)
  return bytes(result)
 def read_entry(directory,entry,*,identity=None,uid,gid,modes,links,size_limit):
  info=stat_at(directory,entry)
  if info is None: return None,None
  if (not stat.S_ISREG(info.st_mode) or info.st_uid!=uid or info.st_gid!=gid
      or stat.S_IMODE(info.st_mode) not in modes or info.st_nlink not in links
      or info.st_size>size_limit or (identity is not None
       and (info.st_dev,info.st_ino)!=identity)):
   raise SystemExit("preserving changed candidate unit artifact metadata")
  ident=(info.st_dev,info.st_ino)
  fd=os.open(entry,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=directory)
  try:
   opened=os.fstat(fd); data=read_fd(fd,size_limit)
   if ((opened.st_dev,opened.st_ino)!=ident or opened.st_uid!=uid or opened.st_gid!=gid
       or stat.S_IMODE(opened.st_mode) not in modes or opened.st_nlink!=info.st_nlink
       or opened.st_size!=info.st_size or len(data)!=opened.st_size):
    raise SystemExit("preserving changed candidate unit artifact during read")
  finally: os.close(fd)
  current=stat_at(directory,entry)
  if (current is None or (current.st_dev,current.st_ino)!=ident
      or current.st_uid!=uid or current.st_gid!=gid or current.st_nlink!=info.st_nlink
      or current.st_size!=info.st_size or stat.S_IMODE(current.st_mode)!=stat.S_IMODE(info.st_mode)):
   raise SystemExit("candidate unit artifact changed during validation")
  return info,data
 def canonical_record(record):
  return (json.dumps(record,sort_keys=True,separators=(",",":"))+"\n").encode("ascii")
 reload_bytes=canonical_record({"version":1,"action":"daemon-reload","unit":name})
 def parse_record(raw):
  try: record=json.loads(raw)
  except (TypeError,ValueError,json.JSONDecodeError):
   raise SystemExit("candidate unit ownership receipt is malformed")
  if (not isinstance(record,dict) or set(record)!={"version","unit","device","inode","sha256"}
      or type(record.get("version")) is not int or record["version"]!=2
      or record.get("unit")!=name or type(record.get("device")) is not int
      or record["device"]<0 or type(record.get("inode")) is not int
      or record["inode"]<=0 or record.get("sha256")!=hashlib.sha256(payload).hexdigest()
      or raw!=canonical_record(record)):
   raise SystemExit("candidate unit ownership receipt is malformed")
  return record
 def unlink_exact(directory,entry,expected_identity,expected_content,uid,gid,mode,links):
  info,data=read_entry(directory,entry,identity=expected_identity,uid=uid,gid=gid,
                       modes=(mode,),links=links,size_limit=len(expected_content))
  if info is None or data!=expected_content:
   raise SystemExit("preserving changed candidate unit artifact contents")
  current=stat_at(directory,entry)
  if (current is None or (current.st_dev,current.st_ino)!=expected_identity
      or current.st_uid!=uid or current.st_gid!=gid or stat.S_IMODE(current.st_mode)!=mode
      or current.st_nlink not in links or current.st_size!=len(expected_content)):
   raise SystemExit("preserving replaced candidate unit artifact")
  os.unlink(entry,dir_fd=directory)
 def remove_receipt_temp_partial(entry,identity,expected_record_bytes):
  info,data=read_entry(stage,entry,identity=identity,uid=receipt_uid,gid=receipt_gid,
                       modes=(0o600,),links=(1,),size_limit=len(expected_record_bytes))
  if info is None or not expected_record_bytes.startswith(data):
   raise SystemExit("preserving changed partial candidate receipt")
  current=stat_at(stage,entry)
  if (current is None or (current.st_dev,current.st_ino)!=identity
      or current.st_uid!=receipt_uid or current.st_gid!=receipt_gid
      or stat.S_IMODE(current.st_mode)!=0o600 or current.st_nlink!=1
      or current.st_size!=len(data)):
   raise SystemExit("preserving replaced partial candidate receipt")
  os.unlink(entry,dir_fd=stage); os.fsync(stage)
 def validate_reload_file(entry,identity=None,links=(1,)):
  info,data=read_entry(stage,entry,identity=identity,uid=owner_uid,gid=owner_gid,
                       modes=(0o600,),links=links,size_limit=len(reload_bytes))
  if info is None or data!=reload_bytes:
   raise SystemExit("preserving changed candidate reload marker contents")
  return info
 def ensure_reload_marker():
  nonlocal stage
  if stage<0:
   old_umask=os.umask(0)
   try: os.mkdir(stage_name,0o700,dir_fd=parent)
   finally: os.umask(old_umask)
   os.fsync(parent)
   stage=os.open(stage_name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,
                 dir_fd=parent)
   created=os.fstat(stage); current=stat_at(parent,stage_name)
   if (not safe_stage(created) or created.st_dev!=os.fstat(parent).st_dev
       or current is None or (current.st_dev,current.st_ino)!=(created.st_dev,created.st_ino)):
    raise SystemExit("candidate unit private stage metadata differs")
  marker=stat_at(stage,RELOAD_MARKER); temporary=stat_at(stage,RELOAD_MARKER_TEMP)
  if marker is not None:
   marker=validate_reload_file(RELOAD_MARKER,
                               (marker.st_dev,marker.st_ino),links=(1,2))
   if temporary is not None:
    temp=validate_reload_file(RELOAD_MARKER_TEMP,
                              (marker.st_dev,marker.st_ino),links=(2,))
    if marker.st_nlink!=2 or temp.st_nlink!=2:
     raise SystemExit("candidate reload marker hard-link identity differs")
    os.unlink(RELOAD_MARKER_TEMP,dir_fd=stage); os.fsync(stage)
   elif marker.st_nlink!=1:
    raise SystemExit("candidate reload marker link count differs")
   return validate_reload_file(RELOAD_MARKER,
                               (marker.st_dev,marker.st_ino),links=(1,))
  if temporary is not None:
   temp,temp_data=read_entry(stage,RELOAD_MARKER_TEMP,uid=owner_uid,gid=owner_gid,
                             modes=(0o600,),links=(1,),size_limit=len(reload_bytes))
   if not reload_bytes.startswith(temp_data):
    raise SystemExit("preserving changed partial candidate reload marker")
   if temp_data==reload_bytes:
    os.link(RELOAD_MARKER_TEMP,RELOAD_MARKER,src_dir_fd=stage,dst_dir_fd=stage,
            follow_symlinks=False)
    os.fsync(stage)
    linked=validate_reload_file(RELOAD_MARKER,
                                (temp.st_dev,temp.st_ino),links=(2,))
    validate_reload_file(RELOAD_MARKER_TEMP,
                         (temp.st_dev,temp.st_ino),links=(2,))
    os.unlink(RELOAD_MARKER_TEMP,dir_fd=stage); os.fsync(stage)
    return validate_reload_file(RELOAD_MARKER,
                                (linked.st_dev,linked.st_ino),links=(1,))
   current=stat_at(stage,RELOAD_MARKER_TEMP)
   if (current is None or (current.st_dev,current.st_ino)!=(temp.st_dev,temp.st_ino)
       or current.st_nlink!=1 or current.st_size!=len(temp_data)):
    raise SystemExit("candidate partial reload marker changed before cleanup")
   os.unlink(RELOAD_MARKER_TEMP,dir_fd=stage); os.fsync(stage)
  fd=os.open(RELOAD_MARKER_TEMP,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,
             0o600,dir_fd=stage)
  try:
   os.fchown(fd,owner_uid,owner_gid); os.fchmod(fd,0o600)
   view=memoryview(reload_bytes)
   while view:
    count=os.write(fd,view)
    if count<=0: raise OSError("candidate reload marker write made no progress")
    view=view[count:]
   os.fsync(fd)
  finally: os.close(fd)
  os.fsync(stage)
  temp=validate_reload_file(RELOAD_MARKER_TEMP,links=(1,))
  os.link(RELOAD_MARKER_TEMP,RELOAD_MARKER,src_dir_fd=stage,dst_dir_fd=stage,
          follow_symlinks=False)
  os.fsync(stage)
  marker=validate_reload_file(RELOAD_MARKER,(temp.st_dev,temp.st_ino),links=(2,))
  validate_reload_file(RELOAD_MARKER_TEMP,(temp.st_dev,temp.st_ino),links=(2,))
  os.unlink(RELOAD_MARKER_TEMP,dir_fd=stage); os.fsync(stage)
  return validate_reload_file(RELOAD_MARKER,(marker.st_dev,marker.st_ino),links=(1,))
 try:
  if recovery_only:
   return recover_reload_marker(path,owner_uid=owner_uid,owner_gid=owner_gid)
  parent=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
  if not safe_parent(os.fstat(parent)):
   raise SystemExit("candidate unit parent directory is not protected")
  stage_info=stat_at(parent,stage_name); unit_info=stat_at(parent,name)
  receipt_info=stat_at(parent,receipt_name)
  if stage_info is None and unit_info is None and receipt_info is None: return
  if stage_info is not None:
   if not safe_stage(stage_info): raise SystemExit("preserving changed candidate unit private stage")
   stage=os.open(stage_name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,
                 dir_fd=parent)
   opened_stage=os.fstat(stage)
   if ((opened_stage.st_dev,opened_stage.st_ino)!=(stage_info.st_dev,stage_info.st_ino)
       or not safe_stage(opened_stage) or opened_stage.st_dev!=os.fstat(parent).st_dev):
    raise SystemExit("candidate unit private stage identity changed")
   entries=os.listdir(stage)
   receipt_temps=[entry for entry in entries if RECEIPT_TEMP_RE.fullmatch(entry)]
   if (any(entry not in (UNIT_TEMP,RELOAD_MARKER,RELOAD_MARKER_TEMP)
           and not RECEIPT_TEMP_RE.fullmatch(entry) for entry in entries)
       or len(receipt_temps)>1):
    raise SystemExit("preserving unknown candidate unit private-stage entry")
   receipt_temp=receipt_temps[0] if receipt_temps else None
  else:
   receipt_temp=None
  final_unit=None; final_unit_data=None; staged_unit=None; staged_unit_data=None
  if unit_info is not None:
   final_unit,final_unit_data=read_entry(parent,name,uid=owner_uid,gid=owner_gid,
                                         modes=(0o644,),links=(1,2),size_limit=len(payload))
   if final_unit_data!=payload:
    raise SystemExit("preserving changed candidate unit contents")
  if stage>=0 and UNIT_TEMP in os.listdir(stage):
   staged_unit,staged_unit_data=read_entry(stage,UNIT_TEMP,uid=owner_uid,gid=owner_gid,
                                           modes=(0o600,0o644),links=(1,2),size_limit=len(payload))
   if (not payload.startswith(staged_unit_data)
       or (stat.S_IMODE(staged_unit.st_mode)==0o644 and staged_unit_data!=payload)
       or (staged_unit.st_nlink==2 and staged_unit_data!=payload)):
    raise SystemExit("preserving changed candidate unit temporary contents")
  if final_unit is not None and staged_unit is not None:
   unit_id=(final_unit.st_dev,final_unit.st_ino)
   if ((staged_unit.st_dev,staged_unit.st_ino)!=unit_id
       or final_unit.st_nlink!=2 or staged_unit.st_nlink!=2):
    raise SystemExit("preserving candidate unit with changed hard-link identity")
  elif final_unit is not None:
   unit_id=(final_unit.st_dev,final_unit.st_ino)
   if final_unit.st_nlink!=1: raise SystemExit("candidate unit link count is unexpected")
  elif staged_unit is not None:
   unit_id=(staged_unit.st_dev,staged_unit.st_ino)
   if staged_unit.st_nlink!=1: raise SystemExit("candidate unit temporary link count is unexpected")
  else: unit_id=None

  if receipt_info is not None:
   final_receipt,final_receipt_data=read_entry(
    parent,receipt_name,uid=receipt_uid,gid=receipt_gid,modes=(0o600,),links=(1,2),size_limit=4096)
   parsed_final=parse_record(final_receipt_data)
  else:
   final_receipt=final_receipt_data=parsed_final=None
  if receipt_temp is not None:
   staged_receipt,staged_receipt_data=read_entry(
    stage,receipt_temp,uid=receipt_uid,gid=receipt_gid,modes=(0o600,),links=(1,2),size_limit=4096)
  else:
   staged_receipt=staged_receipt_data=None
  parsed_temp=None
  if staged_receipt_data is not None and staged_receipt_data:
   try:
    maybe=json.loads(staged_receipt_data)
    if isinstance(maybe,dict) and canonical_record(maybe)==staged_receipt_data:
     parsed_temp=parse_record(staged_receipt_data)
   except (ValueError,TypeError,json.JSONDecodeError,SystemExit):
    if staged_receipt.st_nlink==2:
     raise SystemExit("candidate linked receipt is malformed")
  parsed=parsed_final or parsed_temp
  if unit_id is not None:
   record={"version":2,"unit":name,"device":unit_id[0],"inode":unit_id[1],
           "sha256":hashlib.sha256(payload).hexdigest()}
   expected_record_bytes=canonical_record(record)
   if parsed is not None and parsed!=record:
    raise SystemExit("candidate receipt does not identify its staged unit")
  elif parsed is not None:
   record=parsed; unit_id=(record["device"],record["inode"])
   expected_record_bytes=canonical_record(record)
  else:
   record=None; expected_record_bytes=None
  if staged_receipt_data is not None:
   if expected_record_bytes is None:
    raise SystemExit("preserving candidate receipt without unit identity evidence")
   if not expected_record_bytes.startswith(staged_receipt_data):
    raise SystemExit("preserving changed candidate receipt temporary contents")
   if staged_receipt.st_nlink==2 and staged_receipt_data!=expected_record_bytes:
    raise SystemExit("candidate linked receipt is incomplete")
  if final_receipt is not None:
   if record is None or final_receipt_data!=expected_record_bytes:
    raise SystemExit("preserving changed candidate ownership receipt contents")
   receipt_id=(final_receipt.st_dev,final_receipt.st_ino)
   if final_receipt.st_nlink==2:
    if (staged_receipt is None or (staged_receipt.st_dev,staged_receipt.st_ino)!=receipt_id
        or staged_receipt.st_nlink!=2):
     raise SystemExit("candidate receipt hard-link identity differs")
   elif staged_receipt is not None:
    raise SystemExit("candidate receipt link count is inconsistent")
  elif staged_receipt is not None and staged_receipt.st_nlink!=1:
   raise SystemExit("candidate staged receipt link count is unexpected")
  if owner_present:
   if (set(owner)!={"version","unit","device","inode","sha256","receipt_device","receipt_inode"}
       or owner_record!=record or type(receipt_identity) is not tuple or len(receipt_identity)!=2
       or final_receipt is None
       or receipt_identity!=(final_receipt.st_dev,final_receipt.st_ino)
       or type(owner.get("receipt_device")) is not int or type(owner.get("receipt_inode")) is not int
       or (owner["receipt_device"],owner["receipt_inode"])!=receipt_identity):
    raise SystemExit("candidate ownership receipt identity differs")
  elif final_receipt is not None:
   raise SystemExit("candidate final receipt has no validated owner record")
  elif receipt_identity is not None:
   raise SystemExit("candidate receipt identity was supplied without a receipt")
  if unit_info is not None and record is None:
   raise SystemExit("preserving candidate unit without a safe ownership record")
  if stage<0 and unit_info is not None and final_receipt is None:
   raise SystemExit("preserving candidate unit without private stage or receipt")
  if stage>=0 and final_unit is not None and staged_unit is None and final_receipt is None:
   raise SystemExit("preserving candidate unit whose recovery link is missing")
  if unit_id is not None and record is not None and unit_id!=(record["device"],record["inode"]):
   raise SystemExit("candidate unit inode identity differs from ownership record")

  # Remove incomplete receipt first while unit inode evidence remains. A full
  # receipt stays until both unit links are gone, making every crash state recoverable.
  ensure_reload_marker()
  if (staged_receipt is not None and final_receipt is None
      and staged_receipt_data!=expected_record_bytes):
   if unit_id is None: raise SystemExit("preserving partial receipt without unit evidence")
   remove_receipt_temp_partial(receipt_temp,(staged_receipt.st_dev,staged_receipt.st_ino),
                               expected_record_bytes)
   staged_receipt=None; staged_receipt_data=None
  if final_unit is not None:
   unlink_exact(parent,name,(final_unit.st_dev,final_unit.st_ino),payload,
                owner_uid,owner_gid,0o644,(final_unit.st_nlink,))
   os.fsync(parent)
  if staged_unit is not None:
   current_links=staged_unit.st_nlink-(1 if final_unit is not None else 0)
   unlink_exact(stage,UNIT_TEMP,(staged_unit.st_dev,staged_unit.st_ino),staged_unit_data,
                owner_uid,owner_gid,stat.S_IMODE(staged_unit.st_mode),(current_links,))
   os.fsync(stage)
  if final_receipt is not None:
   if staged_receipt is not None and final_receipt.st_nlink==2:
    unlink_exact(parent,receipt_name,(final_receipt.st_dev,final_receipt.st_ino),
                 expected_record_bytes,receipt_uid,receipt_gid,0o600,(2,))
   else:
    unlink_exact(parent,receipt_name,(final_receipt.st_dev,final_receipt.st_ino),
                 expected_record_bytes,receipt_uid,receipt_gid,0o600,(1,))
   os.fsync(parent)
  if staged_receipt is not None and stat_at(stage,receipt_temp) is not None:
   current_links=staged_receipt.st_nlink-(1 if final_receipt is not None else 0)
   unlink_exact(stage,receipt_temp,(staged_receipt.st_dev,staged_receipt.st_ino),
                expected_record_bytes,receipt_uid,receipt_gid,0o600,(current_links,))
   os.fsync(stage)
  if stat_at(parent,name) is not None or stat_at(parent,receipt_name) is not None:
   raise SystemExit("candidate unit artifacts remain after exact cleanup")
  marker=validate_reload_file(RELOAD_MARKER,links=(1,))
  if set(os.listdir(stage))!={RELOAD_MARKER}:
   raise SystemExit("preserving unknown candidate unit stage contents")
  os.fsync(stage); os.fsync(parent)
  subprocess.run(["/usr/bin/systemctl","daemon-reload"],check=True,
   stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
  current=stat_at(parent,stage_name); opened=os.fstat(stage)
  if (current is None or (current.st_dev,current.st_ino)!=(opened.st_dev,opened.st_ino)
      or not safe_stage(current)):
   raise SystemExit("candidate unit private stage changed after daemon-reload")
  validate_reload_file(RELOAD_MARKER,(marker.st_dev,marker.st_ino),links=(1,))
  os.unlink(RELOAD_MARKER,dir_fd=stage); os.fsync(stage)
  if os.listdir(stage): raise SystemExit("preserving unknown candidate unit stage contents")
  os.close(stage); stage=-1
  os.rmdir(stage_name,dir_fd=parent); os.fsync(parent)
 finally:
  for fd in (stage,parent):
   if fd>=0:
    try: os.close(fd)
    except OSError: pass
if __name__=="__main__":
 path=pathlib.Path(sys.argv[1]); payload=base64.b64decode(sys.argv[2],validate=True)
 owner=json.loads(base64.b64decode(sys.argv[3],validate=True))
 receipt_values=(int(sys.argv[4]),int(sys.argv[5]))
 receipt_identity=None if receipt_values==(-1,-1) else receipt_values
 recovery_only=len(sys.argv)>6 and sys.argv[6]=="recover"
 if len(sys.argv)>6 and sys.argv[6] not in ("recover",):
  raise SystemExit("candidate unit remover action is invalid")
 recovered=remove_candidate_unit(path,payload,owner,receipt_identity,
                                 recovery_only=recovery_only)
 if recovery_only: print("RECOVERED" if recovered else "NO_RECOVERY",flush=True)
'''


_CANDIDATE_UNIT_VERIFY = r'''import base64,os,pathlib,stat,sys
path=pathlib.Path(sys.argv[1]); expected=base64.b64decode(sys.argv[2],validate=True)
device,inode=int(sys.argv[3]),int(sys.argv[4])
owner_uid,owner_gid=int(sys.argv[5]),int(sys.argv[6])
directory=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
try:
 info=os.stat(path.name,dir_fd=directory,follow_symlinks=False)
 if (not stat.S_ISREG(info.st_mode) or info.st_uid!=owner_uid or info.st_gid!=owner_gid
     or stat.S_IMODE(info.st_mode)!=0o644 or info.st_nlink not in (1,2)
     or (info.st_dev,info.st_ino)!=(device,inode) or info.st_size!=len(expected)):
  raise SystemExit("preserving changed candidate unit metadata")
 fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=directory)
 try:
  opened=os.fstat(fd)
  if ((opened.st_dev,opened.st_ino)!=(device,inode) or opened.st_uid!=owner_uid
      or opened.st_gid!=owner_gid or stat.S_IMODE(opened.st_mode)!=0o644
      or opened.st_nlink!=info.st_nlink or opened.st_size!=len(expected)
      or os.read(fd,len(expected)+1)!=expected):
   raise SystemExit("preserving changed candidate unit contents")
 finally: os.close(fd)
 current=os.stat(path.name,dir_fd=directory,follow_symlinks=False)
 if ((current.st_dev,current.st_ino)!=(device,inode) or current.st_uid!=owner_uid
     or current.st_gid!=owner_gid or stat.S_IMODE(current.st_mode)!=0o644
     or current.st_nlink!=info.st_nlink or current.st_size!=len(expected)):
  raise SystemExit("candidate unit changed during validation")
finally: os.close(directory)
'''


def _candidate_unit_receipt_name(unit: str) -> str:
    return "." + unit + ".owner"


def _candidate_unit_stage_name(unit: str) -> str:
    return "." + unit + ".install-stage"


def _parse_candidate_unit_owner(raw: bytes, *, unit: str) -> dict[str, object]:
    try:
        record = json.loads(raw)
    except (TypeError, json.JSONDecodeError) as error:
        raise RuntimeError("candidate workspace unit ownership receipt is malformed") from error
    expected = {"version", "unit", "device", "inode", "sha256"}
    if (not isinstance(record, dict) or set(record) != expected
            or type(record.get("version")) is not int or record["version"] != 2
            or record.get("unit") != unit
            or type(record.get("device")) is not int or record["device"] < 0
            or type(record.get("inode")) is not int or record["inode"] <= 0
            or not isinstance(record.get("sha256"), str)
            or re.fullmatch(r"[0-9a-f]{64}", record["sha256"]) is None
            or raw != (json.dumps(record, sort_keys=True, separators=(",", ":"))
                       + "\n").encode("ascii")):
        raise RuntimeError("candidate workspace unit ownership receipt is malformed")
    return record


def _remember_candidate_unit_owner(unit: str, raw: str | bytes | None) -> None:
    if isinstance(raw, str):
        raw = raw.encode("utf-8", "strict")
    if not isinstance(raw, bytes):
        return
    try:
        parsed = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return
    expected = {"version", "unit", "device", "inode", "sha256",
                "receipt_device", "receipt_inode"}
    if (isinstance(parsed, dict) and set(parsed) == expected
            and parsed.get("unit") == unit and parsed.get("version") == 2
            and type(parsed.get("device")) is int and parsed["device"] >= 0
            and type(parsed.get("inode")) is int and parsed["inode"] > 0
            and type(parsed.get("receipt_device")) is int
            and parsed["receipt_device"] >= 0
            and type(parsed.get("receipt_inode")) is int
            and parsed["receipt_inode"] > 0
            and isinstance(parsed.get("sha256"), str)
            and re.fullmatch(r"[0-9a-f]{64}", parsed["sha256"]) is not None):
        CANDIDATE_UNIT_OWNERS[unit] = parsed


def install_candidate_workspace_unit(instance) -> str:
    """Atomically publish one fully validated disposable unit without replacement."""
    unit = CONTROL.candidate_workspace_unit(instance)
    path = pathlib.Path("/etc/systemd/system") / unit
    receipt_path = path.with_name(_candidate_unit_receipt_name(unit))
    stage_path = path.with_name(_candidate_unit_stage_name(unit))
    assert_absent(path)
    assert_absent(receipt_path)
    assert_absent(stage_path)
    payload = CONTROL._expected_candidate_workspace_unit_text(instance)
    encoded = base64.b64encode(payload).decode("ascii")
    argv = ["/usr/bin/sudo", "-n", "/usr/bin/python3", "-I", "-c",
            _CANDIDATE_UNIT_INSTALLER, str(path), encoded]
    try:
        result = run(argv, timeout=20, check=False, capture_diagnostics=True,
                     diagnostic_stage="profile_workspace_candidate_unit_install")
    except BaseException:
        command_result = PROFILE_LAST_COMMAND_RESULT or {}
        _remember_candidate_unit_owner(unit, command_result.get("stdout"))
        raise
    _remember_candidate_unit_owner(unit, result.stdout)
    if result.returncode:
        raise RuntimeError("candidate workspace unit atomic installation failed")
    owner = CANDIDATE_UNIT_OWNERS.get(unit)
    require(owner is not None,
            "candidate workspace unit installer omitted its inode ownership record")
    run(["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "daemon-reload"], timeout=10,
        capture_diagnostics=True, diagnostic_stage="profile_workspace_candidate_unit_reload")
    return unit


_CANDIDATE_CGROUP_CLEANUP_CHECK = r'''import importlib.machinery,importlib.util,pathlib,sys
import json
def check_candidate_cgroup(raw, *, module_path, mode="empty", expected=None,
                           root_base=None, walk=None):
 loader=importlib.machinery.SourceFileLoader("candidate_workspace_inventory",module_path)
 spec=importlib.util.spec_from_loader(loader.name,loader)
 if spec is None or spec.loader is None: raise SystemExit("workspace inventory helper unavailable")
 module=importlib.util.module_from_spec(spec); sys.modules[loader.name]=module
 spec.loader.exec_module(module)
 options={"missing_ok":True}
 identity_options={"missing_ok":True}
 if root_base is not None: options["root_base"]=pathlib.Path(root_base)
 if root_base is not None: identity_options["root_base"]=pathlib.Path(root_base)
 if walk is not None: options["walk"]=walk
 try:
  if mode=="capture":
   identity=module._cgroup_directory_identity(raw,**identity_options)
   return {"identity":identity}
  if mode=="verify":
   current=module._cgroup_directory_identity(raw,**identity_options)
   captured=expected.get("identity") if isinstance(expected,dict) else None
   if captured is not None and (not isinstance(captured,list) or len(captured)!=2
                                or any(type(value) is not int for value in captured)):
    raise module.Refused("captured candidate cgroup identity is malformed")
   if captured is None:
    if current is not None: raise module.Refused("candidate cgroup appeared after capture")
    return None
   if current is None: return None
   if list(current)!=captured: raise module.Refused("candidate cgroup identity changed")
   members=module._cgroup_members(raw,**options)
   if members: raise module.Refused("candidate cgroup still has processes")
   if module._cgroup_directory_identity(raw,**identity_options)!=current:
    raise module.Refused("candidate cgroup identity changed during verification")
   return None
  members=module._cgroup_members(raw,**options)
 except module.Refused as error: raise SystemExit(str(error)) from error
 if members: raise SystemExit("candidate cgroup still has processes")
 return None
if __name__=="__main__":
 if len(sys.argv)!=5: raise SystemExit("invalid candidate cgroup cleanup input")
 result=check_candidate_cgroup(sys.argv[3],module_path=sys.argv[1],mode=sys.argv[2],
                               expected=json.loads(sys.argv[4]))
 if sys.argv[2]=="capture": print(json.dumps(result,sort_keys=True,separators=(",",":")))
'''


def cleanup_candidate_workspace_unit(instance) -> None:
    """Retry a validated reload marker, then remove only receipt- or stage-proven files."""
    unit = CONTROL.candidate_workspace_unit(instance)
    path = pathlib.Path("/etc/systemd/system") / unit
    info = SINGLETON_CI.protected_path_lstat(path)
    receipt_path = path.with_name(_candidate_unit_receipt_name(unit))
    receipt_info = SINGLETON_CI.protected_path_lstat(receipt_path)
    stage_path = path.with_name(_candidate_unit_stage_name(unit))
    stage_info = SINGLETON_CI.protected_path_lstat(stage_path)
    if info is None and receipt_info is None and stage_info is not None:
        recovery = run(
            ["/usr/bin/sudo", "-n", "/usr/bin/python3", "-I", "-c",
             _CANDIDATE_UNIT_REMOVER, str(path), base64.b64encode(b"").decode("ascii"),
             base64.b64encode(b"{}").decode("ascii"), "-1", "-1", "recover"],
            timeout=20, check=False, capture_diagnostics=True,
            diagnostic_stage="profile_workspace_candidate_unit_reload_recovery")
        require(recovery.returncode == 0,
                "candidate daemon-reload recovery marker could not be safely retried")
        recovery_status = recovery.stdout
        if isinstance(recovery_status, bytes):
            recovery_status = recovery_status.decode("ascii", "strict")
        if recovery_status.strip() == "RECOVERED":
            CANDIDATE_UNIT_OWNERS.pop(unit, None)
            return
        require(recovery_status.strip() in ("", "NO_RECOVERY"),
                "candidate daemon-reload recovery returned an unexpected status")
    if info is None and receipt_info is None and stage_info is None:
        CANDIDATE_UNIT_OWNERS.pop(unit, None)
        return
    if stage_info is not None:
        require(stat.S_ISDIR(stage_info["mode"]) and stage_info["uid"] == 0
                and stage_info["gid"] == 0
                and stat.S_IMODE(stage_info["mode"]) == 0o700
                and stage_info["nlink"] == 2,
                "preserving changed candidate workspace private stage")
    if receipt_info is not None:
        require(stat.S_ISREG(receipt_info["mode"])
                and receipt_info["uid"] == 0 and receipt_info["gid"] == 0
                and stat.S_IMODE(receipt_info["mode"]) == 0o600
                and receipt_info["nlink"] in (1, 2)
                and type(receipt_info.get("device")) is int
                and type(receipt_info.get("inode")) is int and receipt_info["inode"] > 0,
                "preserving changed candidate workspace ownership receipt")
        receipt_bytes = SINGLETON_CI.protected_file_bytes(receipt_path, limit=4096)
        owner = _parse_candidate_unit_owner(receipt_bytes, unit=unit)
    else:
        owner = {}
    memory_owner = CANDIDATE_UNIT_OWNERS.get(unit)
    if memory_owner is not None:
        require(receipt_info is not None
                and (memory_owner.get("receipt_device"), memory_owner.get("receipt_inode"))
                == (receipt_info.get("device"), receipt_info.get("inode"))
                and all(memory_owner.get(key) == owner.get(key)
                        for key in ("version", "unit", "device", "inode", "sha256")),
                "preserving changed candidate workspace unit ownership evidence")
    mapping_path = CONTROL.MAPPING_ROOT / instance.name / "profile.json"
    mapping_info = SINGLETON_CI.protected_path_lstat(mapping_path)
    require(mapping_info is not None and stat.S_ISREG(mapping_info["mode"])
            and mapping_info["uid"] == 0 and mapping_info["gid"] == 0
            and stat.S_IMODE(mapping_info["mode"]) == 0o600
            and mapping_info["nlink"] == 1,
            "preserving candidate workspace unit because its protected mapping is unavailable")
    core = CONTROL._core()
    try:
        mapping = json.loads(SINGLETON_CI.protected_file_bytes(
            mapping_path, limit=1024 * 1024))
        mapped_instance = core.instance_from_mapping(
            mapping, expected_name=instance.name, expected_owner_uid=instance.owner_uid,
            require_ready=True)
    except (OSError, RuntimeError, TypeError, ValueError, json.JSONDecodeError,
            core.Refused) as error:
        raise RuntimeError(
            "preserving candidate workspace unit because its protected mapping is invalid") from error
    assignment = mapping.get("workspace") if isinstance(mapping, dict) else None
    require(mapping.get("runtime", {}).get("sha") == instance.runtime_sha
            and isinstance(assignment, dict)
            and isinstance(mapped_instance.workspace_path, str)
            and type(mapped_instance.workspace_device) is int
            and type(mapped_instance.workspace_inode) is int,
            "preserving candidate workspace unit because its protected assignment is unavailable")
    expected = CONTROL._expected_candidate_workspace_unit_text(mapped_instance)
    if owner:
        require(owner["sha256"] == hashlib.sha256(expected).hexdigest(),
                "preserving candidate workspace unit whose ownership receipt content differs")
    elif info is not None:
        require(stage_info is not None,
                "preserving candidate workspace unit without receipt or recovery stage")
    if info is not None:
        require(stat.S_ISREG(info["mode"]) and info["uid"] == 0 and info["gid"] == 0
                and stat.S_IMODE(info["mode"]) == 0o644 and info["nlink"] in (1, 2)
                and (not owner or (info.get("device"), info.get("inode"))
                     == (owner["device"], owner["inode"])),
                "preserving changed candidate workspace unit inode or metadata")
        if info["nlink"] == 1:
            require(owner,
                    "preserving candidate unit without an ownership receipt")
            require(SINGLETON_CI.protected_file_bytes(path, limit=64 * 1024) == expected,
                    "preserving changed candidate workspace unit evidence")
        else:
            run(["/usr/bin/sudo", "-n", "/usr/bin/python3", "-I", "-c",
                 _CANDIDATE_UNIT_VERIFY, str(path),
                 base64.b64encode(expected).decode("ascii"),
                 str(info["device"]), str(info["inode"]), "0", "0"],
                timeout=10, capture_diagnostics=True,
                diagnostic_stage="profile_workspace_candidate_unit_verify")
    expected_group = "/system.slice/" + unit
    if info is None:
        captured_group = expected_group
    else:
        control_group = run(
            ["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "show", "--no-pager",
             "--property=ControlGroup", "--value", unit],
            timeout=15, capture_diagnostics=True,
            diagnostic_stage="profile_workspace_candidate_cgroup_capture").stdout.strip()
        require(control_group in ("", expected_group),
                "preserving candidate workspace unit with an unexpected cgroup path")
        captured_group = control_group or expected_group
    capture = run(
        ["/usr/bin/sudo", "-n", "/usr/bin/python3", "-I", "-c",
         _CANDIDATE_CGROUP_CLEANUP_CHECK,
         str(REPO / "lib/vm/system-vm-workspace.py"), "capture", captured_group, "{}"],
        timeout=15, capture_diagnostics=True,
        diagnostic_stage="profile_workspace_candidate_cgroup_identity_capture")
    try:
        captured_identity = json.loads(capture.stdout)
    except (TypeError, json.JSONDecodeError) as error:
        raise RuntimeError("could not capture candidate cgroup identity") from error
    require(isinstance(captured_identity, dict)
            and set(captured_identity) == {"identity"}
            and (captured_identity["identity"] is None
                 or (isinstance(captured_identity["identity"], list)
                     and len(captured_identity["identity"]) == 2
                     and all(type(value) is int for value in captured_identity["identity"])
                     and captured_identity["identity"][0] >= 0
                     and captured_identity["identity"][1] > 0)),
            "candidate cgroup identity capture is malformed")
    state = SINGLETON_CI.service_state(unit) if info is None else None
    if info is None and state.get("LoadState") == "not-found":
        require(state.get("ActiveState") in ("inactive", "failed")
                and state.get("MainPID") == "0",
                "uninstalled candidate workspace unit still has an active process")
    else:
        run(["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "stop", unit],
            timeout=45, check=False, capture_diagnostics=True,
            diagnostic_stage="profile_workspace_candidate_cleanup")
        state = SINGLETON_CI.service_state(unit)
        require(state.get("ActiveState") in ("inactive", "failed")
                and state.get("MainPID") == "0",
                "candidate workspace unit did not stop before cleanup")
    run(["/usr/bin/sudo", "-n", "/usr/bin/python3", "-I", "-c",
         _CANDIDATE_CGROUP_CLEANUP_CHECK,
         str(REPO / "lib/vm/system-vm-workspace.py"), "verify", captured_group,
         json.dumps(captured_identity, sort_keys=True, separators=(",", ":"))],
        timeout=15, capture_diagnostics=True,
        diagnostic_stage="profile_workspace_candidate_cgroup_cleanup")
    run(["/usr/bin/sudo", "-n", "/usr/bin/python3", "-I", "-c",
         _CANDIDATE_UNIT_REMOVER, str(path), base64.b64encode(expected).decode("ascii"),
         base64.b64encode(json.dumps(
             owner | ({"receipt_device": receipt_info["device"],
                      "receipt_inode": receipt_info["inode"]} if receipt_info is not None else {}),
             sort_keys=True,
                                      separators=(",", ":")).encode("ascii")).decode("ascii"),
         str(receipt_info["device"] if receipt_info is not None else -1),
         str(receipt_info["inode"] if receipt_info is not None else -1)],
        timeout=20, capture_diagnostics=True,
        diagnostic_stage="profile_workspace_candidate_unit_remove")
    CANDIDATE_UNIT_OWNERS.pop(unit, None)


def qualify_candidate_workspace_order(instance, owner_uid: int,
                                      workspace: pathlib.Path, sha: str,
                                      assignment_snapshot=None,
                                      assignment_snapshot_error: Exception | None = None) -> None:
    """Attempt the separate candidate only after production isolation is proven."""
    global PROFILE_QUALIFICATION_PHASE
    candidate_unit = CONTROL.candidate_workspace_unit(instance)
    begin_profile_qualification_attempt(
        candidate_unit, "profile_workspace_candidate_order_production_isolation",
        diagnostic_unit=instance.workspace_unit)
    require(instance.runtime_sha == sha,
            "candidate-order qualification profile differs from the verified source SHA")
    candidate_path = pathlib.Path("/etc/systemd/system") / candidate_unit
    candidate_receipt_path = candidate_path.with_name(
        _candidate_unit_receipt_name(candidate_unit))
    candidate_stage_path = candidate_path.with_name(
        _candidate_unit_stage_name(candidate_unit))
    try:
        if assignment_snapshot_error is not None:
            raise RuntimeError("protected workspace assignment snapshot was unavailable") \
                from assignment_snapshot_error
        if assignment_snapshot is None:
            assignment_snapshot = _workspace_assignment_snapshot(instance)
        assert_absent(candidate_path)
        assert_absent(candidate_receipt_path)
        assert_absent(candidate_stage_path)
        _prepare_candidate_order_isolation(
            instance, workspace, assignment_snapshot)
    except BaseException as error:
        snapshot = capture_qualification_failure_snapshot(
            "candidate", error)
        snapshot["cleanup_result"] = "not-attempted"
        _attach_qualification_failure_snapshots(error, [snapshot])
        if not isinstance(error, Exception):
            raise
        detail = SINGLETON_CI.sanitize_diagnostic_output(str(error))[:300]
        print("workspace_order_candidate=NOT_EXERCISED "
              f"reason=isolation-prerequisites-failed error={type(error).__name__}:"
              f"{detail}", flush=True)
        failure = RuntimeError("workspace-order candidate was not exercised because isolation "
                               "prerequisites were not proven")
        _attach_qualification_failure_snapshots(failure, [snapshot])
        raise failure from error

    install_attempted = False
    candidate_error = None
    candidate_snapshot = None
    cleanup_error = None
    cleanup_snapshot = None
    evidence = None
    try:
        # Mark ownership before calling the installer: it may publish the exact
        # unit and fail during daemon-reload or command completion.
        install_attempted = True
        begin_profile_qualification_attempt(
            candidate_unit, "profile_workspace_candidate_order_install")
        unit = install_candidate_workspace_unit(instance)
        require(unit == candidate_unit,
                "candidate installer returned a different protected unit identity")
        PROFILE_QUALIFICATION_PHASE = "profile_workspace_candidate_order_start"
        run(["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "start", unit],
            timeout=75, capture_diagnostics=True,
            diagnostic_stage=PROFILE_QUALIFICATION_PHASE)
        evidence = verify_profile_workspace_service(
            instance, owner_uid, workspace,
            bootstrap_order=WORKSPACE_POLICY.BootstrapOrder.PID_MOUNT_FIRST_CANDIDATE,
            unit_name=unit)
        production_state = SINGLETON_CI.service_state(instance.workspace_unit)
        require(production_state.get("ActiveState") in ("inactive", "failed")
                and production_state.get("MainPID") == "0",
                "candidate-order qualification unexpectedly restarted production workspace")
        _require_qemu_stopped(instance)
        _require_workspace_assignment_snapshot(instance, assignment_snapshot)
    except BaseException as error:
        candidate_error = error
        candidate_snapshot = capture_qualification_failure_snapshot(
            "candidate", error)
        candidate_snapshot["cleanup_result"] = (
            "pending" if install_attempted else "not-attempted")
        _attach_qualification_failure_snapshots(error, [candidate_snapshot])
    finally:
        if install_attempted:
            begin_profile_qualification_attempt(
                candidate_unit, "profile_workspace_candidate_order_cleanup")
            # The cleanup helper captures candidate cgroup identity before its
            # first stop and removes only the exact rendered unit.
            try:
                cleanup_candidate_workspace_unit(instance)
                assert_absent(candidate_path)
                # Reuse the installed control path to prove no holders/jobs or
                # stale listener evidence survived candidate teardown.
                begin_profile_qualification_attempt(
                    candidate_unit,
                    "profile_workspace_candidate_order_production_cleanup",
                    diagnostic_unit=instance.workspace_unit)
                prepare_profile_workspace_for_unit_only(instance, workspace, REPO)
                _require_workspace_assignment_snapshot(instance, assignment_snapshot)
                _require_qemu_stopped(instance)
                state = SINGLETON_CI.service_state(instance.workspace_unit)
                require(state.get("ActiveState") in ("inactive", "failed")
                        and state.get("MainPID") == "0",
                        "production workspace restarted during candidate cleanup")
                for path in (instance.workspace_socket,
                             pathlib.Path(str(instance.workspace_socket) + ".pid")):
                    require(SINGLETON_CI.protected_path_lstat(path) is None,
                            f"candidate cleanup left workspace socket evidence: {path.name}")
            except BaseException as error:
                cleanup_error = error
                cleanup_snapshot = capture_qualification_failure_snapshot(
                    "cleanup", error)
                _attach_qualification_failure_snapshots(error, [cleanup_snapshot])

    if candidate_snapshot is not None:
        candidate_snapshot["cleanup_result"] = "FAIL" if cleanup_error is not None else "PASS"
    if cleanup_error is not None and candidate_snapshot is None:
        cleanup_snapshot["cleanup_result"] = "FAIL"

    if evidence is not None:
        print("workspace_order_candidate_effective_unit=" + json.dumps(
            evidence["unit"], sort_keys=True, separators=(",", ":")), flush=True)
        print("workspace_order_candidate_process=" + json.dumps(
            evidence["process"], sort_keys=True, separators=(",", ":")), flush=True)
        print("workspace_order_candidate_verification=PASS", flush=True)
    if candidate_error is not None:
        detail = SINGLETON_CI.sanitize_diagnostic_output(str(candidate_error))[:300]
        print(f"workspace_order_candidate=FAIL error={type(candidate_error).__name__}:"
              f"{detail}", flush=True)
    if cleanup_error is None and install_attempted:
        print("workspace_order_candidate_cleanup=PASS", flush=True)
    elif cleanup_error is not None:
        detail = SINGLETON_CI.sanitize_diagnostic_output(str(cleanup_error))[:300]
        print(f"workspace_order_candidate_cleanup=FAIL error={type(cleanup_error).__name__}:"
              f"{detail}", flush=True)

    if candidate_error is None and evidence is not None and cleanup_error is None \
            and install_attempted:
        print("workspace_order_candidate=PASS pid_namespace_owner=initial-userns "
              "differs_from_production=true production_pid_namespace_owner=mapped-userns "
              "production_equivalence=false", flush=True)
    failures = []
    for label, error in (("candidate", candidate_error), ("cleanup", cleanup_error)):
        if error is not None:
            detail = SINGLETON_CI.sanitize_diagnostic_output(str(error))[:500]
            failures.append(f"{label}={type(error).__name__}:{detail}")
    if failures:
        cancellation = next((error for error in (candidate_error, cleanup_error)
                             if error is not None and not isinstance(error, Exception)), None)
        snapshots = []
        if candidate_snapshot is not None:
            snapshots.append(candidate_snapshot)
        if cleanup_snapshot is not None:
            snapshots.append(cleanup_snapshot)
        if cancellation is not None:
            _attach_qualification_failure_snapshots(cancellation, snapshots)
            raise cancellation
        failure = RuntimeError("workspace-order candidate attempt failed: " + "; ".join(failures))
        _attach_qualification_failure_snapshots(failure, snapshots)
        raise failure from (candidate_error or cleanup_error)


def append_last_command_diagnostics(lines: list[str]) -> None:
    """Preserve bounded argv, exit status, and separate streams for the last command."""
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
                 if key not in ("stdout", "stderr")}, sort_keys=True, separators=(",", ":")))
            for stream in ("stdout", "stderr"):
                value = result.get(stream)
                if isinstance(value, str):
                    safe = SINGLETON_CI.sanitize_diagnostic_output(value)
                    lines.append(f"last_command_{stream}_begin")
                    lines.append(safe[-8000:] if safe else "[empty]")
                    lines.append(f"last_command_{stream}_end")
                else:
                    lines.append(f"last_command_{stream}=[streamed to Actions log; not captured]")


def append_qualification_failure_diagnostics(
        lines: list[str], snapshots: list[dict[str, object]], outcomes: list[str]) -> None:
    """Render each attempt's captured failure state, not later cleanup state."""
    for outcome in outcomes:
        lines.append(_diagnostic_text(outcome, limit=256))
    for index, snapshot in enumerate(snapshots, 1):
        label = _diagnostic_text(snapshot.get("label"), limit=64) or "unknown"
        phase = _diagnostic_text(snapshot.get("phase"), limit=256) or "unavailable"
        unit = snapshot.get("unit")
        if not isinstance(unit, str) or PROFILE_WORKSPACE_UNIT_RE.fullmatch(unit) is None:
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
            else:
                lines.append(f"failure_command_{stream}=not-captured")
        cleanup_result = snapshot.get("cleanup_result")
        if isinstance(cleanup_result, str):
            lines.append(f"candidate_cleanup_result={_diagnostic_text(cleanup_result, limit=32)}")


def append_qualification_failure_unit_diagnostics(
        lines: list[str], snapshots: list[dict[str, object]], properties: str) -> None:
    """Collect unit properties and scoped journal evidence for every failed attempt."""
    for index, snapshot in enumerate(snapshots, 1):
        unit = snapshot.get("unit")
        if not isinstance(unit, str) or PROFILE_WORKSPACE_UNIT_RE.fullmatch(unit) is None:
            continue
        label = _diagnostic_text(snapshot.get("label"), limit=64) or "unknown"
        phase = _diagnostic_text(snapshot.get("phase"), limit=256) or "unavailable"
        lines.append(f"--- qualification-failure-unit[{index}] attempt={label} "
                     f"phase={phase} unit={unit} ---")
        command = ["/usr/bin/systemctl", "show", "--no-pager", f"--property={properties}", unit]
        invocation_id = None
        try:
            return_code, output, truncated = SINGLETON_CI.bounded_diagnostic_command(command)
            invocation_id = workspace_unit_invocation_id_from_properties(
                output, unit, returncode=return_code, truncated=truncated)
            output = SINGLETON_CI.sanitize_diagnostic_output(
                redact_workspace_identity_properties(output))
            suffix = " truncated=true" if truncated else ""
            lines.append(f"--- failure-unit-properties attempt={label} "
                         f"exit={return_code}{suffix} ---")
            lines.append(output[-8000:] if output else "[no output]")
        except (OSError, subprocess.SubprocessError, ValueError) as error:
            lines.append(f"--- failure-unit-properties attempt={label} "
                         f"unavailable={type(error).__name__} ---")
        lines.append(f"--- failure-unit-bootstrap-diagnostic attempt={label} "
                     f"phase={phase} unit={unit} ---")
        lines.extend(workspace_unit_journal_diagnostic_summary(unit, invocation_id).splitlines())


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
    """Build a fixed generated-unit query after this qualification's cursor."""
    cursor = PROFILE_JOURNAL_CURSOR
    if (not isinstance(cursor, str) or KERNEL_JOURNAL_CURSOR_RE.fullmatch(cursor) is None
            or not isinstance(workspace_unit, str)
            or PROFILE_WORKSPACE_UNIT_RE.fullmatch(workspace_unit) is None
            or (invocation_id is not None
                and (not isinstance(invocation_id, str)
                     or SYSTEMD_INVOCATION_ID_RE.fullmatch(invocation_id) is None))):
        return None
    command = ["/usr/bin/sudo", "-n", "/usr/bin/journalctl", "--no-pager",
               f"--after-cursor={cursor}",
               "-u", workspace_unit, "-n", str(WORKSPACE_JOURNAL_LIMIT), "--output=json"]
    return command


def workspace_unit_invocation_id_from_properties(
        output: str, workspace_unit: str, *, returncode: int = 0,
        truncated: bool = False) -> str | None:
    """Read only the generated workspace unit's systemd InvocationID property."""
    if (returncode != 0 or truncated or not isinstance(output, str)
            or len(output.encode("utf-8", "replace")) > 256 * 1024
            or not isinstance(workspace_unit, str)
            or PROFILE_WORKSPACE_UNIT_RE.fullmatch(workspace_unit) is None):
        return None
    current_unit = None
    identifiers = []
    for line in output.splitlines():
        if line.startswith("Id="):
            current_unit = line[3:] if line[3:] == workspace_unit else None
        elif line.startswith("InvocationID=") and current_unit == workspace_unit:
            identifiers.append(line[len("InvocationID="):])
    if len(identifiers) != 1:
        return None
    invocation_id = identifiers[0]
    if (SYSTEMD_INVOCATION_ID_RE.fullmatch(invocation_id) is None
            or set(invocation_id) == {"0"}):
        return None
    return invocation_id.lower()


def redact_workspace_identity_properties(output: str) -> str:
    """Keep InvocationID and unit identity values out of printed property output."""
    return "\n".join(
        line for line in output.splitlines()
        if not line.startswith(("Id=", "InvocationID=")))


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
    """Normalize selected service facts; never include free-form journal text."""
    if WORKSPACE_JOURNAL_EXEC_FAILURE_RE.fullmatch(message):
        return message[:WORKSPACE_JOURNAL_MAX_MESSAGE_BYTES]
    exit_match = WORKSPACE_JOURNAL_EXIT_RE.fullmatch(message)
    if exit_match:
        return (f"{exit_match.group(1)} process exited, code={exit_match.group(2)}, "
                f"status={exit_match.group(3)}")
    if message.startswith("Failed to start "):
        return "systemd reported workspace service start failure."
    if message.startswith("Failed to stop "):
        return "systemd reported workspace service stop failure."
    if message.startswith("workspace helper refused:"):
        return "workspace helper reported a refusal."
    if message.startswith("workspace namespace child refused:"):
        return "workspace namespace child reported a refusal."
    if message.startswith(("Error: [Errno ", "OSError: [Errno ",
                           "FileNotFoundError: [Errno ")):
        return "workspace helper reported an operating-system error."
    if message == "Start request repeated too quickly.":
        return message
    return None


def summarize_workspace_unit_journal_output(
        output: str, workspace_unit: str, invocation_id: str | None, *,
        returncode: int = 0, truncated: bool = False,
        command_timed_out: bool = False) -> str:
    """Render structured failures and bounded, scoped, sanitized unit messages."""
    if not isinstance(output, str):
        return "state=unavailable reason=invalid-output"
    if (not isinstance(workspace_unit, str)
            or PROFILE_WORKSPACE_UNIT_RE.fullmatch(workspace_unit) is None):
        return "state=unavailable reason=invalid-generated-unit"
    if (invocation_id is not None
            and (not isinstance(invocation_id, str)
                 or SYSTEMD_INVOCATION_ID_RE.fullmatch(invocation_id) is None)):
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

    if returncode != 0:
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
            return "state=unavailable reason=journal-command-failed"
        partial_reasons.append("journal-command-failed")

    failures: list[dict[str, object]] = []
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
        if (not recognized and type(value) is dict
                and value.get("MESSAGE") is not None
                and (value.get("_SYSTEMD_UNIT") == workspace_unit
                     or value.get("UNIT") == workspace_unit
                     or value.get("OBJECT_SYSTEMD_UNIT") == workspace_unit)):
            observed_invocation = value.get("_SYSTEMD_INVOCATION_ID")
            if (invocation_id is None or observed_invocation is None
                    or (isinstance(observed_invocation, str)
                        and observed_invocation.lower() == invocation_id.lower())):
                message = value.get("MESSAGE")
                if (isinstance(message, str)
                        and len(message.encode("utf-8", "replace"))
                        <= WORKSPACE_JOURNAL_MAX_RECORD_BYTES):
                    safe_message = _safe_workspace_journal_message(message)
                    if safe_message and safe_message not in journal_messages:
                        journal_messages.append(safe_message)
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
    for index, message in enumerate(journal_messages[:WORKSPACE_JOURNAL_MAX_MESSAGES], start=1):
        lines.append(f"journal_message[{index}]={message}")
    if len(journal_messages) > WORKSPACE_JOURNAL_MAX_MESSAGES:
        lines.append(f"additional_journal_messages_omitted="
                     f"{len(journal_messages) - WORKSPACE_JOURNAL_MAX_MESSAGES}")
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
            output_limit=WORKSPACE_JOURNAL_MAX_BYTES, kill_on_output_limit=True,
            merge_stderr=True, preserve_capture_prefix=True)
        raw_output = result.stdout or b""
        if isinstance(raw_output, bytes):
            raw_output = raw_output.decode("utf-8", "replace")
        return summarize_workspace_unit_journal_output(
            raw_output, workspace_unit, invocation_id,
            returncode=result.returncode,
            truncated=bool(getattr(result, "output_truncated", False)))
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
            truncated=True, command_timed_out=True)
    except Exception:
        # Optional journal evidence must never expose command output or paths.
        return "state=unavailable reason=journal-command-unavailable"


def append_workspace_unit_journal_diagnostic(
        lines: list[str], workspace_unit: str, invocation_id: str | None) -> None:
    lines.append("--- profile-workspace-bootstrap-diagnostic ---")
    lines.extend(workspace_unit_journal_diagnostic_summary(
        workspace_unit, invocation_id).splitlines())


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
            candidate_order_diagnostic = (
                isinstance(selected_failure_unit, str)
                and selected_failure_unit != instance.workspace_unit
            ) or diagnostic_phase in {
                "profile_workspace_candidate_order_install",
                "profile_workspace_candidate_order_start",
                "profile_workspace_candidate_order_cleanup",
            } or diagnostic_phase.startswith((
                "profile_workspace_candidate_cgroup_",
                "profile_workspace_candidate_cleanup",
                "profile_workspace_candidate_unit_",
            ))
            if (isinstance(selected_failure_unit, str)
                    and PROFILE_WORKSPACE_UNIT_RE.fullmatch(selected_failure_unit) is not None):
                diagnostic_workspace_unit = selected_failure_unit
            elif candidate_order_diagnostic:
                diagnostic_workspace_unit = CONTROL.candidate_workspace_unit(instance)
            else:
                diagnostic_workspace_unit = instance.workspace_unit
            properties = (
                "Id,InvocationID,LoadState,ActiveState,SubState,Result,MainPID,ControlPID,ExecMainCode,"
                "ExecMainStatus,ExecMainStartTimestamp,ExecMainExitTimestamp,TimeoutStartUSec,"
                "TimeoutStopUSec,ExecStart,ExecStartPost,ExecStop,User,Group,SupplementaryGroups,"
                "FragmentPath,DropInPaths,NeedDaemonReload,"
                "RuntimeDirectory,RuntimeDirectoryMode,UMask,"
                "CapabilityBoundingSet,AmbientCapabilities,NoNewPrivileges,PrivateUsers,"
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
            try:
                return_code, output, truncated = SINGLETON_CI.bounded_diagnostic_command(
                    property_command)
                workspace_invocation_id = workspace_unit_invocation_id_from_properties(
                    output, diagnostic_workspace_unit, returncode=return_code,
                    truncated=truncated)
                output = redact_workspace_identity_properties(output)
                output = SINGLETON_CI.sanitize_diagnostic_output(output)
                suffix = " truncated=true" if truncated else ""
                property_lines = [f"--- profile-unit-properties exit={return_code}{suffix} ---",
                                  output or "[no output]"]
            except (OSError, subprocess.SubprocessError, ValueError) as error:
                property_lines = [
                    f"--- profile-unit-properties unavailable ({type(error).__name__}) ---"]

            # Emit the extracted, allowlisted bootstrap failure before verbose
            # unit properties and configuration, without printing it a second time.
            append_workspace_unit_journal_diagnostic(
                lines, diagnostic_workspace_unit, workspace_invocation_id)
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
                ("metrics-socket-ancestry", ["/usr/bin/sudo", "-n", "/usr/bin/python3", "-I",
                 "-c", SINGLETON_CI.METRICS_PATH_METADATA_SCRIPT,
                 str(instance.metrics_socket)]),
            )
            for label, argv in commands:
                try:
                    return_code, output, truncated = SINGLETON_CI.bounded_diagnostic_command(argv)
                    output = SINGLETON_CI.sanitize_diagnostic_output(output)
                    suffix = " truncated=true" if truncated else ""
                    lines.append(f"--- {label} exit={return_code}{suffix} ---")
                    lines.append(output or "[no output]")
                except (OSError, subprocess.SubprocessError, ValueError) as error:
                    lines.append(f"--- {label} unavailable ({type(error).__name__}) ---")

            lines.append("--- system-journal ---")
            lines.append("state=omitted reason=raw-system-journal-disabled")
            append_kernel_journal_diagnostic(lines)

            try:
                evidence = profile_workspace_process_evidence(
                    instance, unit_name=diagnostic_workspace_unit)
                lines.append("--- profile-workspace-process-evidence ---")
                lines.append(json.dumps(evidence, sort_keys=True, separators=(",", ":")))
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

    lines.append("named_profile_failure_diagnostics=END")
    payload = ("\n".join(lines) + "\n").encode("utf-8", errors="replace")
    if len(payload) > PROFILE_DIAGNOSTIC_LIMIT:
        payload = payload[:PROFILE_DIAGNOSTIC_LIMIT - 40] + b"\n[artifact truncated]\n"
    print(payload.decode("utf-8", errors="replace"), end="", flush=True)
    runner_temp = os.environ.get("RUNNER_TEMP", "")
    if not runner_temp.startswith("/"):
        print("profile_diagnostics_artifact=unavailable (RUNNER_TEMP missing)", flush=True)
        return
    artifact = pathlib.Path(runner_temp) / PROFILE_DIAGNOSTIC_NAME
    try:
        fd = os.open(artifact, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600)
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
    except (OSError, ValueError) as error:
        print(f"profile_diagnostics_artifact=unavailable ({type(error).__name__})", flush=True)


def qualify_workspace_services_only(first, workspace: pathlib.Path, sha: str, env: dict[str, str]) -> None:
    """Two generated production services, no QEMU and no substitute FUSE backend."""
    global PROFILE_QUALIFICATION_PHASE
    owner_uid = os.getuid()
    PROFILE_QUALIFICATION_PHASE = "profile_workspace_services_peer_install"
    run([str(REPO / "lab"), "vm", "profile", "install", PROFILE_PEER_NAME,
         "--prefix", str(CI_INSTALL_PREFIX)], timeout=600, env=env, capture_diagnostics=True)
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
        probe_service_namespace(instance, "workspace", target, workspace_marker=markers[index],
                                peer_pid=daemons[1-index]["pid"], workspace_only=True)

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
    for instance, path in ((reassigned, replacement), (peer, peer_workspace)):
        cleanup_profile(owner_uid, sha, name=instance.name)
        # Reuse the production restart barrier for strict inactive/MainPID0,
        # no-job and recursive-cgroup-empty postconditions after final down.
        prepare_profile_workspace_for_unit_only(instance, path, REPO)
        require(SINGLETON_CI.service_state(instance.workspace_unit).get("ActiveState") == "inactive"
                and SINGLETON_CI.protected_path_lstat(instance.workspace_socket) is None,
                "workspace-only cleanup left an active service or socket")
    print("named_profile_workspace_services_qualification=PASS production_services=2 "
          "qemu_started=false guest_requests=false peer_denial=true proc_parent_escape=blocked "
          "failed_restart=true reassignment=true cleanup=true", flush=True)


def qualification(*, service_only: bool = False,
                  candidate_order_only: bool = False,
                  diagnostic_prepare_only: bool = False) -> None:
    global PROFILE_JOURNAL_CURSOR, PROFILE_QUALIFICATION_PHASE, PROFILE_STARTED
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

    paths = (
        TRUST_KEY, OWNER_RECORD, CONTROL_HELPER, CONTROL_SUDOERS,
        CONTROL.PROFILE_VIRTIOFS_ROOT_RECIPE, CONTROL.PROFILE_VIRTIOFS_ROOT,
        pathlib.Path("/etc/little-mester-vm/profiles"),
        pathlib.Path("/var/lib/little-mester-vm/profiles"),
        pathlib.Path("/run/little-mester-vm-profiles"),
        pathlib.Path("/etc/systemd/system") / instance.vm_unit,
        pathlib.Path("/etc/systemd/system") / instance.proxy_unit,
        pathlib.Path("/etc/systemd/system") / instance.workspace_unit,
        pathlib.Path("/etc/systemd/system") / CONTROL.candidate_workspace_unit(instance),
        pathlib.Path("/etc/systemd/system") / instance.metrics_unit,
        instance.workspace_dropin,
        pathlib.Path("/etc/little-mester-vm/profiles") / PROFILE_PEER_NAME,
        pathlib.Path("/var/lib/little-mester-vm/profiles") / PROFILE_PEER_NAME,
        pathlib.Path("/etc/systemd/system") / peer_instance.vm_unit,
        pathlib.Path("/etc/systemd/system") / peer_instance.proxy_unit,
        pathlib.Path("/etc/systemd/system") / peer_instance.workspace_unit,
        pathlib.Path("/etc/systemd/system") / peer_instance.metrics_unit,
        peer_instance.workspace_dropin,
        pathlib.Path("/var/lib/little-mester-vm/bases") / "28e6cfe70a195c262710462f8047639f7948b48adcb4a3f1417fe1a53850ab6d",
    )
    for path in paths:
        assert_absent(path)
    assert_absent(candidate)
    for username in (instance.vm_user, instance.proxy_user, instance.workspace_user,
                      peer_instance.vm_user, peer_instance.proxy_user, peer_instance.workspace_user):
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

    capture_profile_journal_cursor()
    PROFILE_QUALIFICATION_PHASE = Stage.PROFILE_CANDIDATE_INSTALL.value
    candidate_timer = STAGE_REPORTING.StageTimer()
    with candidate_timer.timed_stage(Stage.PROFILE_CANDIDATE_INSTALL):
        SINGLETON_CI.install_pinned_candidate(
            sha, timeout=180, workspace_services_only=service_only,
            command_runner=lambda argv, **options: run(
                argv, reporter=candidate_timer, stage=Stage.PROFILE_CANDIDATE_INSTALL,
                progress_interval=15, capture_diagnostics=True, **options))
        candidate_info = SINGLETON_CI.protected_path_lstat(candidate)
        require(candidate_info is not None and stat.S_ISDIR(candidate_info["mode"])
                and candidate_info["uid"] == 0 and candidate_info["gid"] == 0
                and stat.S_IMODE(candidate_info["mode"]) == 0o755,
                "owner candidate installer did not publish the protected pinned runtime")
        print(f"profile_candidate_install=PASS sha={sha} owner={owner.pw_name}", flush=True)

    # Enroll the owner and install fixed host prerequisites through the same
    # production installer used by the singleton acceptance path. This job has
    # its own fresh runner, so it cannot rely on the default-instance job.
    PROFILE_QUALIFICATION_PHASE = Stage.PROFILE_HOST_ENROLLMENT.value
    timed_run(Stage.PROFILE_HOST_ENROLLMENT,
              ["/usr/bin/sudo", "-n", str(candidate / "tools/vm-system-install"),
               "--prepare-profile-host", "--owner", owner.pw_name],
              timeout=300, capture_diagnostics=True)
    verify_profile_host_preparation()
    assert_absent(pathlib.Path("/usr/lib/little-mester-vm/parent-provision.py"))
    print("profile_host_enrollment=PASS installer=production-vm-system-install", flush=True)
    # sudo initializes supplementary groups from the newly enrolled account.
    # Run the entire remaining qualification (including Python GID fixtures) in
    # that real owner credential context, not just individual owner commands.
    preserve_environment = "GITHUB_SHA,RUNNER_TEMP,LM_CI_SOURCE_HEAD_SHA"
    enrolled_mode = _enrolled_qualification_mode(
        service_only=service_only, candidate_order_only=candidate_order_only,
        diagnostic_prepare_only=diagnostic_prepare_only)
    run(["/usr/bin/sudo", "-n", "-u", owner.pw_name,
         f"--preserve-env={preserve_environment}",
         "/usr/bin/python3", str(pathlib.Path(__file__).resolve()),
         *enrolled_mode],
        timeout=1800)


def _enrolled_qualification_mode(*, service_only: bool,
                                  candidate_order_only: bool,
                                  diagnostic_prepare_only: bool = False) -> list[str]:
    if diagnostic_prepare_only:
        if not service_only or candidate_order_only:
            raise ValueError("diagnostic profile preparation requires service-only mode")
        return ["--enrolled-workspace-diagnostic-prepare-only"]
    if candidate_order_only:
        if not service_only:
            raise ValueError("candidate workspace-order coverage requires service-only mode")
        return ["--enrolled-workspace-order-candidate-only"]
    return ["--enrolled-workspace-services"] if service_only else ["--enrolled-profile"]


def qualification_enrolled(*, service_only: bool = False,
                            candidate_order_only: bool = False,
                            diagnostic_prepare_only: bool = False) -> None:
    global PROFILE_QUALIFICATION_PHASE, PROFILE_STARTED
    sha = os.environ["GITHUB_SHA"]
    owner_uid = os.getuid()
    owner = pwd.getpwuid(owner_uid)
    candidate = CI_INSTALL_PARENT / sha
    instance = CONTROL._instance(PROFILE_NAME, owner_uid, sha)
    peer_instance = CONTROL._instance(PROFILE_PEER_NAME, owner_uid, sha)
    control_gid = __import__("grp").getgrnam("lm-vm-control").gr_gid
    require(control_gid in os.getgroups(), "owner process must refresh enrolled supplementary groups")
    capture_profile_journal_cursor()

    PROFILE_QUALIFICATION_PHASE = Stage.PROFILE_SIGNATURE.value
    with tempfile.TemporaryDirectory(prefix="lm-profile-signing-",
                                     dir=os.environ.get("RUNNER_TEMP")) as raw_temp:
        temp = pathlib.Path(raw_temp)
        with STAGE_REPORTING.StageTimer().timed_stage(Stage.PROFILE_SIGNATURE):
            _, public_key, bundle, signature = create_signed_bundle(sha, temp)
        PROFILE_QUALIFICATION_PHASE = Stage.PROFILE_CONTROL_INSTALL.value
        control_timer = STAGE_REPORTING.StageTimer()
        with control_timer.timed_stage(Stage.PROFILE_CONTROL_INSTALL):
            run(["/usr/bin/sudo", "-n", "/usr/bin/install", "-o", "root", "-g", "root",
                 "-m", "0644", str(public_key), str(TRUST_KEY)], timeout=15,
                reporter=control_timer, stage=Stage.PROFILE_CONTROL_INSTALL, progress_interval=15,
                capture_diagnostics=True)
            run(["/usr/bin/sudo", "-n", "/usr/bin/python3", "-I",
                 str(candidate / "tools/vm-system-install"), "--install-profile-control",
                 "--bundle", str(bundle), "--signature", str(signature)], timeout=90,
                reporter=control_timer, stage=Stage.PROFILE_CONTROL_INSTALL, progress_interval=15,
                capture_diagnostics=True)
            SINGLETON_CI.verify_profile_control_assets(sha)
            assert_absent(pathlib.Path("/usr/lib/little-mester-vm/parent-provision.py"))
        print("profile_control_signature=PASS signature=ephemeral-ed25519 key=runner-only", flush=True)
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
        os.chmod(workspace, 0o700)
        workspace_info = os.lstat(workspace)
        require(workspace_info.st_uid == owner_uid and stat.S_IMODE(workspace_info.st_mode) == 0o700,
                "hosted workspace fixture has unsafe ownership or mode")
        PROFILE_QUALIFICATION_PHASE = Stage.PROFILE_INSTALL.value
        timed_run(Stage.PROFILE_INSTALL,
                  [str(REPO / "lab"), "vm", "profile", "install", PROFILE_NAME,
                   "--prefix", str(CI_INSTALL_PREFIX)], timeout=600, env=env,
                  capture_diagnostics=True)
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
                and (overlay_info["device"], overlay_info["inode"])
                == (disk_record["device"], disk_record["inode"])
                and overlay_info["size"] >= 65536
                and 0 < disk_record["allocated_bytes"] < 64 * 1024**3,
                "ready profile mapping does not identify its protected sparse overlay")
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

        if diagnostic_prepare_only:
            prepare_workspace_diagnostic_profile(instance, workspace, sha)
            return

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
                instance, owner_uid, workspace)
            print("profile_workspace_unit_only_process=" + json.dumps(
                standalone_evidence["process"], sort_keys=True,
                separators=(",", ":")), flush=True)
            print("profile_workspace_unit_only_socket=" + json.dumps(
                standalone_evidence["socket_metadata"], sort_keys=True,
                separators=(",", ":")), flush=True)

        standalone_evidence = None
        if candidate_order_only:
            assignment_snapshot = None
            assignment_snapshot_error = None
            try:
                assignment_snapshot = _workspace_assignment_snapshot(instance)
            except Exception as error:
                assignment_snapshot_error = error

            def candidate_workspace_attempt() -> None:
                qualify_candidate_workspace_order(
                    instance, owner_uid, workspace, sha,
                    assignment_snapshot=assignment_snapshot,
                    assignment_snapshot_error=assignment_snapshot_error)

            run_workspace_order_attempts(
                production_attempt=production_workspace_attempt,
                candidate_attempt=candidate_workspace_attempt,
                production_cleanup=lambda: cleanup_interrupted_production_workspace(instance))
        else:
            production_workspace_attempt()
        if service_only:
            if candidate_order_only:
                return
            qualify_workspace_services_only(instance, workspace, sha, env)
            PROFILE_STARTED = False
            return
        qemu_still_stopped = SINGLETON_CI.service_state(instance.vm_unit)
        require(qemu_still_stopped.get("ActiveState") in ("inactive", "failed")
                and qemu_still_stopped.get("MainPID") == "0",
                "workspace-only qualification unexpectedly started named profile QEMU")
        timed_run(Stage.PROFILE_WORKSPACE_UNIT_ONLY_DOWN,
                  [str(REPO / "lab"), "vm", "profile", "down", PROFILE_NAME],
                  timeout=90, env=env, capture_diagnostics=True)
        require(SINGLETON_CI.service_state(instance.workspace_unit).get("ActiveState")
                in ("inactive", "failed")
                and SINGLETON_CI.protected_path_lstat(instance.workspace_socket) is None
                and SINGLETON_CI.protected_path_lstat(
                    pathlib.Path(str(instance.workspace_socket) + ".pid")) is None,
                "workspace-only qualification did not stop and clean its socket")
        print("profile_workspace_unit_only=PASS installed_unit=true qemu_started=false "
              "namespace=true nr_open=true descriptor_limit=true", flush=True)

        # Now exercise the normal owner command, which starts workspace first,
        # verifies the live daemon, and only then starts QEMU.
        PROFILE_QUALIFICATION_PHASE = Stage.PROFILE_VM_START_READINESS.value
        startup_timer = STAGE_REPORTING.StageTimer()
        with startup_timer.timed_stage(Stage.PROFILE_VM_START_READINESS):
            run([str(REPO / "lab"), "vm", "profile", "up", PROFILE_NAME,
                 "--dir", str(workspace)],
                 timeout=1050, env=env, reporter=startup_timer,
                 stage=Stage.PROFILE_VM_START_READINESS, progress_interval=15,
                 capture_diagnostics=True,
                 progress=_profile_startup_progress(instance))
        mapping = json.loads(SINGLETON_CI.protected_file_bytes(mapping_path, limit=1024 * 1024))
        require(mapping.get("workspace", {}).get("path") == str(workspace),
                "profile did not commit its exact requested workspace assignment")
        _mapping, instance = load_qualification_instance(PROFILE_NAME, owner_uid, sha)
        timed_run(Stage.PROFILE_STATUS,
                  [str(REPO / "lab"), "vm", "profile", "status", PROFILE_NAME],
                  timeout=30, env=env)
        workspace_service_evidence = verify_profile_workspace_service(instance, owner_uid, workspace)
        print("profile_workspace_process=" + json.dumps(
            workspace_service_evidence["process"], sort_keys=True,
            separators=(",", ":")), flush=True)
        print("profile_workspace_socket=" + json.dumps(
            workspace_service_evidence["socket_metadata"], sort_keys=True,
            separators=(",", ":")), flush=True)
        proc_view = workspace_service_evidence["proc_exposure"]
        print("profile_workspace_proc_exposure=PASS fresh_proc=true pid1_only=true "
              "read_only=true", flush=True)
        print("profile_workspace_service=PASS effective_unit=true process_identity=true "
              "unit_minimal_root=true daemon_workspace_root=true namespace=true",
              flush=True)
        verify_profile_network(instance)
        metrics_before = profile_metrics_identity(instance)
        profile_guest_ssh(instance, SYSTEM_ACCEPTANCE.host_metrics_contract_command())
        profile_guest_ssh(instance, SYSTEM_ACCEPTANCE.direct_egress_blocked_command())
        workspace_token = uuid.uuid4().hex
        workspace_marker = verify_profile_workspace(instance, workspace, workspace_token)
        persistence_marker = f".lm-system-accept-{uuid.uuid4().hex}"
        persistence_value = "profile-disk-" + uuid.uuid4().hex
        persistence_command = SYSTEM_ACCEPTANCE._guest_persistence_marker_command(
            "create", persistence_marker, persistence_value)
        profile_guest_ssh(instance, persistence_command)
        print("profile_workspace_network_metrics=PASS guest_write=true direct_egress=blocked",
              flush=True)
        ssh_timer = STAGE_REPORTING.StageTimer()
        with ssh_timer.timed_stage(Stage.PROFILE_INTERACTIVE_SSH):
            pty_ssh(env, reporter=ssh_timer)
        print("profile_ssh=PASS strict_host_key_pinned_interactive_session=true", flush=True)
        tui_timer = STAGE_REPORTING.StageTimer()
        with tui_timer.timed_stage(Stage.PROFILE_TUI):
            pty_tui(env, reporter=tui_timer)
        print("profile_tui=PASS public_tty_route=true model_calls=0", flush=True)

        timed_run(Stage.PROFILE_FORCED_PROCESS_STOP,
                  ["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "kill",
                   "--signal=KILL", "--kill-who=main", instance.vm_unit],
                  timeout=30, env=env)
        forced_deadline = time.monotonic() + 30
        while time.monotonic() < forced_deadline:
            forced_state = SINGLETON_CI.service_state(instance.vm_unit)
            if (forced_state.get("ActiveState") in ("inactive", "failed")
                    and forced_state.get("MainPID") == "0"):
                break
            time.sleep(0.25)
        else:
            raise RuntimeError("forced profile QEMU stop did not reach a dead systemd state")
        timed_run(Stage.PROFILE_FORCED_STOP_RECOVERY_CLEANUP,
                  [str(REPO / "lab"), "vm", "profile", "down", PROFILE_NAME],
                  timeout=90, env=env, progress=_profile_shutdown_progress(instance))
        require(SINGLETON_CI.protected_path_lstat(instance.qmp_socket) is None
                and SINGLETON_CI.protected_path_lstat(instance.metrics_socket) is None
                and SINGLETON_CI.protected_path_lstat(instance.workspace_socket) is None
                and SINGLETON_CI.protected_path_lstat(
                    pathlib.Path(str(instance.workspace_socket) + ".pid")) is None
                and SINGLETON_CI.protected_path_lstat(instance.proxy_port_file) is None,
                "forced-stop cleanup left stale QMP, workspace socket/pid, or proxy evidence")
        timed_run(Stage.PROFILE_FORCED_STOP_RECOVERY_RESTART,
                  [str(REPO / "lab"), "vm", "profile", "up", PROFILE_NAME],
                  timeout=1050, env=env, reporter=startup_timer,
                  stage=Stage.PROFILE_FORCED_STOP_RECOVERY_RESTART, progress_interval=15,
                  progress=_profile_startup_progress(instance))
        _mapping, instance = load_qualification_instance(PROFILE_NAME, owner_uid, sha)
        verify_profile_network(instance)
        metrics_after = profile_metrics_identity(instance)
        require(metrics_after[0] != metrics_before[0],
                "profile metrics process identity did not rotate after forced-stop recovery")
        profile_guest_ssh(instance, SYSTEM_ACCEPTANCE.host_metrics_contract_command())
        profile_guest_ssh(instance, SYSTEM_ACCEPTANCE._guest_persistence_marker_command(
            "verify", persistence_marker, persistence_value))
        verify_profile_workspace_readback(instance, workspace_marker, workspace_token)
        require(workspace_marker.read_text(encoding="ascii") == "guest-workspace-" + workspace_token,
                "workspace fixture changed across forced-stop recovery")
        print("profile_forced_stop_recovery=PASS disk_marker=true workspace=true metrics_run_id_rotated=true",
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
        timed_run(Stage.PROFILE_INSTALL,
                  [str(REPO / "lab"), "vm", "profile", "install", PROFILE_PEER_NAME,
                   "--prefix", str(CI_INSTALL_PREFIX)], timeout=600, env=env,
                  capture_diagnostics=True)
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
            peer_instance, owner_uid, peer_workspace)
        require(peer_workspace_evidence["unit"].get("ActiveState") == "active",
                "peer profile workspace process did not reach its active installed unit")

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
        instance = qualify_public_workspace_reassignment(
            instance, peer_instance, workspace, reassigned_workspace, denied_workspace,
            workspace_token, persistence_marker, persistence_value, env)
        workspace = reassigned_workspace
        workspace_marker = workspace / ".profile-guest-fixture"
        workspace_token = "workspace-b-token"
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

        timed_run(Stage.PROFILE_GRACEFUL_SHUTDOWN,
                  [str(REPO / "lab"), "vm", "profile", "down", PROFILE_PEER_NAME],
                  timeout=90, env=env,
                  progress=_profile_shutdown_progress(peer_instance))
        peer_states = [SINGLETON_CI.service_state(unit).get("ActiveState")
                       for unit in (peer_instance.vm_unit, peer_instance.proxy_unit,
                                    peer_instance.workspace_unit, peer_instance.metrics_unit)]
        require(all(state in ("inactive", "failed") for state in peer_states),
                f"peer profile did not stop independently: {peer_states}")
        require(SINGLETON_CI.service_state(instance.vm_unit).get("ActiveState") == "active",
                "stopping the peer profile affected the first profile VM")
        profile_guest_ssh(instance, SYSTEM_ACCEPTANCE.host_metrics_contract_command())
        print("profile_peer_down=PASS primary_vm_remained_active=true persistent_state=retained",
              flush=True)

        timed_run(Stage.PROFILE_GRACEFUL_SHUTDOWN,
                  [str(REPO / "lab"), "vm", "profile", "down", PROFILE_NAME],
                  timeout=90, env=env, progress=_profile_shutdown_progress(instance))

        states = []
        for unit in (instance.vm_unit, instance.proxy_unit,
                     instance.workspace_unit, instance.metrics_unit):
            states.append(SINGLETON_CI.service_state(unit).get("ActiveState"))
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
        require(workspace_marker.read_text(encoding="ascii") == "guest-workspace-" + workspace_token,
                "profile down changed the assigned host workspace")
        PROFILE_STARTED = False
        print("profile_down=PASS all_units_stopped=true persistent_disk_seed_workspace=retained", flush=True)

    print("named_profile_kvm_qualification=PASS path=signed-install/workspace/network/metrics/"
          "ssh/tui/forced-stop-restart/down kvm=real")


def main() -> int:
    sha = os.environ.get("GITHUB_SHA", "")
    if not SHA_RE.fullmatch(sha):
        print("profile qualification requires GITHUB_SHA", file=sys.stderr)
        return 2
    if sys.argv[1:] == ["--cleanup"]:
        failures = []
        try:
            cleanup_timer = STAGE_REPORTING.StageTimer()
            for name in PROFILE_QUALIFICATION_NAMES:
                try:
                    cleanup_candidate_workspace_unit(
                        CONTROL._instance(name, os.getuid(), sha))
                except BaseException as error:  # noqa: BLE001 - retain all cleanup outcomes
                    detail = SINGLETON_CI.sanitize_diagnostic_output(str(error))[:500]
                    failures.append(f"{name}-candidate:{type(error).__name__}:{detail}")
                try:
                    with cleanup_timer.timed_stage(Stage.PROFILE_FINAL_CLEANUP):
                        cleanup_profile(os.getuid(), sha, name=name, reporter=cleanup_timer)
                except BaseException as error:  # noqa: BLE001 - continue exact fixture cleanup
                    detail = SINGLETON_CI.sanitize_diagnostic_output(str(error))[:500]
                    failures.append(f"{name}:{type(error).__name__}:{detail}")
            if failures:
                raise RuntimeError("; ".join(failures))
            return 0
        except BaseException as error:  # noqa: BLE001 - cleanup is an explicit hosted gate
            detail = SINGLETON_CI.sanitize_diagnostic_output(str(error))[:500]
            print(f"profile_cleanup=FAIL error={type(error).__name__}: {detail}",
                  file=sys.stderr, flush=True)
            return 1
    enrolled_modes = (
        ["--enrolled-profile"], ["--enrolled-workspace-services"],
        ["--enrolled-workspace-order-candidate-only"],
        ["--enrolled-workspace-diagnostic-prepare-only"])
    candidate_order_only = sys.argv[1:] in (
        ["--workspace-order-candidate-only"],
        ["--enrolled-workspace-order-candidate-only"])
    diagnostic_prepare_only = sys.argv[1:] in (
        ["--workspace-diagnostic-prepare-only"],
        ["--enrolled-workspace-diagnostic-prepare-only"])
    enrolled = sys.argv[1:] in enrolled_modes
    service_only = (sys.argv[1:] in (
        ["--workspace-services-only"], ["--enrolled-workspace-services"])
        or candidate_order_only or diagnostic_prepare_only)
    if sys.argv[1:] and not (service_only or enrolled):
        print("unsupported hosted profile qualification argument", file=sys.stderr)
        return 2
    try:
        if enrolled:
            qualification_enrolled(
                service_only=service_only, candidate_order_only=candidate_order_only,
                diagnostic_prepare_only=diagnostic_prepare_only)
        elif service_only:
            qualification(service_only=True,
                          candidate_order_only=candidate_order_only,
                          diagnostic_prepare_only=diagnostic_prepare_only)
        else:
            qualification()
        return 0
    except BaseException as error:  # noqa: BLE001 - retain evidence but stop a started guest
        try:
            report_profile_startup_diagnostics(error)
        except BaseException as diagnostic_error:  # noqa: BLE001 - never mask the startup failure
            print(f"profile_diagnostics=FAIL error={type(diagnostic_error).__name__}",
                  file=sys.stderr, flush=True)
        detail = SINGLETON_CI.sanitize_diagnostic_output(str(error))[:500]
        print(f"named_profile_kvm_qualification=FAIL error={type(error).__name__}: {detail}",
              file=sys.stderr, flush=True)
        return 1
    finally:
        if PROFILE_STARTED:
            cleanup_timer = STAGE_REPORTING.StageTimer()
            for name in PROFILE_QUALIFICATION_NAMES:
                try:
                    cleanup_candidate_workspace_unit(
                        CONTROL._instance(name, os.getuid(), sha))
                except BaseException as error:  # noqa: BLE001 - continue exact fixture cleanup
                    detail = SINGLETON_CI.sanitize_diagnostic_output(str(error))[:500]
                    print(f"profile_candidate_cleanup=FAIL name={name} "
                          f"error={type(error).__name__}: {detail}", file=sys.stderr, flush=True)
                try:
                    with cleanup_timer.timed_stage(Stage.PROFILE_FINAL_CLEANUP):
                        cleanup_profile(os.getuid(), sha, name=name, reporter=cleanup_timer)
                except BaseException as error:  # noqa: BLE001 - continue exact fixture cleanup
                    detail = SINGLETON_CI.sanitize_diagnostic_output(str(error))[:500]
                    print(f"profile_cleanup=FAIL name={name} error={type(error).__name__}: {detail}",
                          file=sys.stderr, flush=True)


if __name__ == "__main__":
    raise SystemExit(main())

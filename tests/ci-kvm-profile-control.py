#!/usr/bin/env python3
"""Hosted profile-control bootstrap and shared protected-host test primitives."""

from __future__ import annotations

import atexit
import errno
import grp
import hashlib
import importlib.util
import json
import os
import pathlib
import pwd
import pty
import re
import secrets
import select
import signal
import stat
import subprocess
import sys
import time

REPO = pathlib.Path(__file__).resolve().parent.parent
_STAGE_REPORTING_SPEC = importlib.util.spec_from_file_location(
    "ci_vm_stage_reporting", REPO / "lib/vm/vm-stage-reporting.py")
if _STAGE_REPORTING_SPEC is None or _STAGE_REPORTING_SPEC.loader is None:
    raise RuntimeError("shared VM stage reporter is unavailable")
STAGE_REPORTING = importlib.util.module_from_spec(_STAGE_REPORTING_SPEC)
_STAGE_REPORTING_SPEC.loader.exec_module(STAGE_REPORTING)
Stage = STAGE_REPORTING.Stage
_WORKSPACE_MODULE_SPEC = importlib.util.spec_from_file_location(
    "system_vm_workspace", REPO / "lib/vm/system-vm-workspace.py")
if _WORKSPACE_MODULE_SPEC is None or _WORKSPACE_MODULE_SPEC.loader is None:
    raise RuntimeError("could not load the production workspace BindPaths writer")
WORKSPACE_MODULE = importlib.util.module_from_spec(_WORKSPACE_MODULE_SPEC)
sys.modules[_WORKSPACE_MODULE_SPEC.name] = WORKSPACE_MODULE
_WORKSPACE_MODULE_SPEC.loader.exec_module(WORKSPACE_MODULE)
CI_INSTALL_PREFIX = pathlib.Path("/opt/little-mester")
CI_INSTALL_PARENT = CI_INSTALL_PREFIX / "v3"
PROFILE_CONTROL_INSTALL_ASSETS = {
    "/usr/libexec/little-mester-vm/profile-control":
        ("lib/vm/profile-control.py", 0o755),
    "/usr/libexec/little-mester-vm/profile-control-core.py":
        ("lib/vm/profile-control-core.py", 0o644),
    "/usr/lib/little-mester-vm/profile-virtiofs-root.json":
        ("lib/vm/profile-virtiofs-root.json", 0o644),
    "/usr/lib/little-mester-vm/runtime-root.py": ("lib/vm/runtime-root.py", 0o644),
    "/usr/lib/little-mester-vm/vm-code-lock.py": ("lib/vm/vm-code-lock.py", 0o644),
    "/usr/lib/little-mester-vm/mcp-profile-settings.py":
        ("lib/vm/mcp-profile-settings.py", 0o644),
    "/usr/lib/little-mester-vm/browser-auth-session.py":
        ("lib/vm/browser-auth-session.py", 0o644),
    "/usr/lib/little-mester-vm/callback-listener.py":
        ("lib/vm/callback-listener.py", 0o644),
    "/usr/lib/little-mester-vm/vm-stage-reporting.py":
        ("lib/vm/vm-stage-reporting.py", 0o644),
    "/etc/sudoers.d/little-mester-vm-profile-control":
        ("sudoers/little-mester-vm-profile-control", 0o440),
    "/etc/systemd/system/little-mester-vm.service.d/95-profile-exclusion.conf":
        ("systemd/little-mester-vm.service.d/95-profile-exclusion.conf", 0o644),
    "/etc/systemd/system/little-mester-vm-proxy.service.d/95-profile-exclusion.conf":
        ("systemd/little-mester-vm-proxy.service.d/95-profile-exclusion.conf", 0o644),
    "/etc/systemd/system/little-mester-vm-workspace.service.d/95-profile-exclusion.conf":
        ("systemd/little-mester-vm-workspace.service.d/95-profile-exclusion.conf", 0o644),
    "/etc/systemd/system/little-mester-vm-metrics.service.d/95-profile-exclusion.conf":
        ("systemd/little-mester-vm-metrics.service.d/95-profile-exclusion.conf", 0o644),
    "/usr/lib/tmpfiles.d/little-mester-vm-control.conf":
        ("systemd-tmpfiles/little-mester-vm-control.conf", 0o644),
}
CI_SUDOERS_PATHS = frozenset({
    "/etc/sudoers.d/little-mester-vm-profile-control",
})
PINNED_SOURCE_PATHS = frozenset(
    source for source, _mode in PROFILE_CONTROL_INSTALL_ASSETS.values())
LEGACY_PROVISIONING_PATHS = (
    "/etc/systemd/system/little-mester-vm.service",
    "/etc/systemd/system/little-mester-vm-proxy.service",
    "/etc/systemd/system/little-mester-vm-workspace.service",
    "/etc/systemd/system/little-mester-vm-metrics.service",
    "/etc/systemd/system/little-mester-vm.service.d",
    "/etc/systemd/system/little-mester-vm-proxy.service.d",
    "/etc/systemd/system/little-mester-vm-workspace.service.d",
    "/etc/systemd/system/multi-user.target.wants/little-mester-vm.service",
    "/etc/systemd/system/multi-user.target.wants/little-mester-vm-proxy.service",
    "/etc/sudoers.d/little-mester-vm",
    "/etc/sudoers.d/little-mester-vm-profile-control",
    "/usr/lib/little-mester-vm",
    "/usr/libexec/little-mester-vm",
    "/usr/lib/little-mester-vm/host-metrics-tui",
    "/etc/little-mester-vm",
    "/etc/little-mester-vm-development",
    "/opt/little-mester",
    "/var/lib/little-mester-vm",
    "/run/little-mester-vm",
    "/run/lm-vm-proxy",
    "/run/little-mester-vm-workspace",
    "/run/little-mester-vm-workspace-share",
)
LEGACY_SERVICE_USERS = ("lm-vm", "lm-vm-proxy")
LEGACY_SERVICE_GROUPS = ("lm-vm", "lm-vm-proxy", "lm-vm-control")
LEGACY_SUDOERS_PATH = "/etc/sudoers.d/little-mester-vm"
DIAGNOSTIC_CAPTURE_LIMIT = 256 * 1024
DIAGNOSTIC_OUTPUT_LIMIT = 24 * 1024
SHA_RE = re.compile(r"[0-9a-f]{40}\Z")
_PROFILE_CONTROL_HELPER_SOURCE = REPO / "tests/ci-kvm-profile-control-helper.py"
_PROFILE_CONTROL_HELPER_INSTALLED: pathlib.Path | None = None


def run(argv: list[str], *, timeout: int = 30, check: bool = True,
        capture: bool = True, env: dict[str, str] | None = None,
        stream: bool | None = None, reporter=None, stage: Stage | None = None,
        progress_interval: float = 0, progress=None) -> subprocess.CompletedProcess:
    result = STAGE_REPORTING.run_process(
        argv, timeout=timeout, capture=capture,
        stream=(not capture if stream is None else stream), output_limit=DIAGNOSTIC_CAPTURE_LIMIT,
        reporter=reporter, stage=stage, operation=pathlib.Path(argv[0]).name,
        progress_interval=progress_interval, progress=progress, env=env)
    if isinstance(result.stdout, bytes):
        result.stdout = result.stdout.decode("utf-8", "replace")
    if isinstance(result.stderr, bytes):
        result.stderr = result.stderr.decode("utf-8", "replace")
    if capture and result.output_truncated:
        raise RuntimeError(f"command output exceeded the fixed {DIAGNOSTIC_CAPTURE_LIMIT}-byte bound")
    if check and result.returncode:
        detail = STAGE_REPORTING.sanitize_output(result.stderr, limit=1200)
        raise RuntimeError(f"command failed ({result.returncode}): {argv[0]} {detail}")
    return result


def service_state(unit: str, *, timeout: int = 30) -> dict[str, str]:
    """Read bounded systemd state for an already validated profile unit name."""
    result = run([
        "/usr/bin/systemctl", "show", "--no-pager",
        "--property=LoadState", "--property=ActiveState", "--property=SubState",
        "--property=MainPID", "--property=Result", "--property=TimeoutStopUSec",
        "--property=ExecMainCode", "--property=ExecMainStatus", "--property=ControlPID",
        "--property=ExecStart", "--property=ExecStartPre", "--property=ExecStartPost",
        "--property=ExecStop", unit,
    ], timeout=timeout)
    return dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)


def bounded_diagnostic_command(argv: list[str], *,
                               input_data: bytes | None = None,
                               timeout: float = 5) -> tuple[int, str, bool]:
    result = bounded_diagnostic_command_details(
        argv, input_data=input_data, timeout=timeout)
    return (-9 if result["timed_out"] else result["returncode"],
            result["output"], result["truncated"])


def bounded_diagnostic_command_details(argv: list[str], *,
                                       input_data: bytes | None = None,
                                       timeout: float = 5) -> dict[str, object]:
    """Run a merged, bounded diagnostic command and retain timeout separately."""
    if type(timeout) not in (int, float) or not 0 < timeout <= 20:
        raise ValueError("diagnostic command timeout is outside its fixed bound")
    try:
        result = STAGE_REPORTING.run_process(
            argv, timeout=timeout, capture=True, output_limit=DIAGNOSTIC_CAPTURE_LIMIT,
            kill_on_output_limit=True, merge_stderr=True, input_data=input_data)
        output = result.stdout or b""
        return {"returncode": result.returncode,
                "output": output.decode("utf-8", errors="replace"),
                "truncated": bool(result.output_truncated), "timed_out": False}
    except subprocess.TimeoutExpired as error:
        output = error.output or b""
        if isinstance(output, str):
            output = output.encode("utf-8", "replace")
        return {"returncode": None,
                "output": output.decode("utf-8", errors="replace"),
                "truncated": True, "timed_out": True}


def sanitize_diagnostic_output(value: str) -> str:
    return STAGE_REPORTING.sanitize_output(value, limit=DIAGNOSTIC_OUTPUT_LIMIT)


def _remove_profile_control_helper() -> None:
    global _PROFILE_CONTROL_HELPER_INSTALLED
    path = _PROFILE_CONTROL_HELPER_INSTALLED
    _PROFILE_CONTROL_HELPER_INSTALLED = None
    if path is not None:
        subprocess.run(["/usr/bin/sudo", "-n", "/usr/bin/unlink", "--", str(path)],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=5, check=False)


def _profile_control_helper_path(*, deadline: float | None = None) -> pathlib.Path:
    global _PROFILE_CONTROL_HELPER_INSTALLED
    if _PROFILE_CONTROL_HELPER_INSTALLED is not None:
        return _PROFILE_CONTROL_HELPER_INSTALLED

    def bounded_timeout(maximum: float, action: str) -> float:
        if deadline is None:
            return maximum
        remaining = deadline - time.monotonic()
        # Keep one second available to remove a partially installed helper
        # after a verification failure, within the caller's original budget.
        available = remaining - 1.0
        if available <= 0:
            raise subprocess.TimeoutExpired(action, maximum)
        return min(maximum, available)

    def remove_failed_install(path: pathlib.Path) -> None:
        remaining = 1.0 if deadline is None else deadline - time.monotonic()
        if remaining <= 0:
            return
        try:
            subprocess.run(
                ["/usr/bin/sudo", "-n", "/usr/bin/unlink", "--", str(path)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=min(1.0, remaining), check=False)
        except (OSError, subprocess.SubprocessError):
            pass

    source = _PROFILE_CONTROL_HELPER_SOURCE
    source_info = os.lstat(source)
    if (not stat.S_ISREG(source_info.st_mode) or source_info.st_nlink != 1
            or source_info.st_size > 512 * 1024):
        raise RuntimeError("checked-in profile-control helper has unsafe source metadata")
    source_bytes = source.read_bytes()
    if len(source_bytes) != source_info.st_size:
        raise RuntimeError("checked-in profile-control helper changed while it was read")
    digest = hashlib.sha256(source_bytes).hexdigest()
    run_info = os.lstat("/run")
    if (not stat.S_ISDIR(run_info.st_mode) or run_info.st_uid != 0
            or run_info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
        raise RuntimeError("root-owned helper installation directory is not protected")
    destination = pathlib.Path(
        f"/run/lm-ci-profile-control-helper-{os.getpid()}-{secrets.token_hex(16)}.py")
    install_started = False
    try:
        install_timeout = bounded_timeout(10, "profile-control helper install")
        install_started = True
        install = subprocess.run(
            ["/usr/bin/sudo", "-n", "/usr/bin/install", "-o", "0", "-g", "0",
             "-m", "0555", "--", str(source), str(destination)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=install_timeout, check=False)
        if install.returncode:
            raise RuntimeError("could not install the protected checked-in profile-control helper")
        metadata = subprocess.run(
            ["/usr/bin/sudo", "-n", "/usr/bin/stat", "--format=%u:%g:%a:%h:%F",
             "--", str(destination)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, timeout=bounded_timeout(5, "profile-control helper metadata"), check=False)
        checksum = subprocess.run(
            ["/usr/bin/sudo", "-n", "/usr/bin/sha256sum", "--", str(destination)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, timeout=bounded_timeout(5, "profile-control helper checksum"), check=False)
        if (metadata.returncode or metadata.stdout.strip() != "0:0:555:1:regular file"
                or checksum.returncode or checksum.stdout.split(maxsplit=1)[0] != digest
                or source.read_bytes() != source_bytes):
            raise RuntimeError("privileged profile-control helper failed protected identity verification")
        _PROFILE_CONTROL_HELPER_INSTALLED = destination
        atexit.register(_remove_profile_control_helper)
        return destination
    except BaseException:
        if install_started:
            remove_failed_install(destination)
        raise


def _run_profile_control_helper(operation: str, request: dict[str, object] | None = None,
                             *, timeout: int = 30) -> subprocess.CompletedProcess:
    deadline = time.monotonic() + timeout
    helper_path = _profile_control_helper_path(deadline=deadline)
    payload = b"" if request is None else json.dumps(
        request, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(payload) > 1024 * 1024:
        raise ValueError("profile-control helper data exceeds its fixed request bound")
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise subprocess.TimeoutExpired("profile-control helper", timeout)
    command = ["/usr/bin/sudo", "-n", "/usr/bin/python3", "-I",
               str(helper_path), operation]
    if request is None:
        return subprocess.run(command, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=remaining, check=False)
    return subprocess.run(command, input=payload, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=remaining, check=False)


def protected_path_lstat(path: pathlib.Path | str, *,
                         timeout: float = 10) -> dict[str, int] | None:
    """Inspect protected path metadata; only a missing component is reported absent."""
    require(type(timeout) in (int, float) and 0 < timeout <= 10,
            "protected path timeout is outside its fixed bound")
    result = _run_profile_control_helper("path-lstat", {"path": str(path)}, timeout=timeout)
    if result.returncode == 3:
        return None
    if result.returncode != 0:
        detail = (result.stderr.decode("utf-8", "replace")
                  if isinstance(result.stderr, bytes) else result.stderr or "").strip()
        raise RuntimeError(f"privileged path inspection failed for {pathlib.Path(path).name}: "
                           f"{detail}")
    try:
        info = json.loads(result.stdout)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise RuntimeError("privileged path inspection returned malformed metadata") from error
    fields = {"mode", "uid", "gid", "nlink", "size", "device", "inode"}
    require(isinstance(info, dict) and set(info) == fields
            and all(type(value) is int for value in info.values()),
            "privileged path inspection returned an unsupported metadata record")
    return info


def protected_paths_lstat(
        paths: list[pathlib.Path | str], *, timeout: float = 10
        ) -> dict[str, dict[str, int] | None]:
    """Inspect a bounded set of protected paths in one privileged helper call."""
    targets = [str(path) for path in paths]
    require(1 <= len(targets) <= 64 and len(set(targets)) == len(targets),
            "protected path batch is empty, oversized, or duplicated")
    require(type(timeout) in (int, float) and 0 < timeout <= 10,
            "protected path batch timeout is outside its fixed bound")
    result = _run_profile_control_helper("paths-lstat", {"paths": targets}, timeout=timeout)
    if result.returncode:
        detail = (result.stderr.decode("utf-8", "replace")
                  if isinstance(result.stderr, bytes) else result.stderr or "").strip()
        raise RuntimeError(f"privileged path batch failed: {detail}")
    try:
        observed = json.loads(result.stdout)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise RuntimeError("protected path batch returned malformed metadata") from error
    require(type(observed) is dict and set(observed) == set(targets),
            "protected path batch returned an unsupported path set")
    fields = {"mode", "uid", "gid", "nlink", "size", "device", "inode"}
    for info in observed.values():
        require(info is None or (
            type(info) is dict and set(info) == fields
            and all(type(value) is int for value in info.values())),
            "protected path batch returned malformed path metadata")
    return observed


def _require_protected_paths_absent(paths, reason: str) -> None:
    """Require protected artifacts absent without mistaking denied traversal for absence."""
    remaining = [str(path) for path in paths if protected_path_lstat(path) is not None]
    require(not remaining, f"{reason}: {remaining}" if remaining else reason)


def protected_file_bytes(path: pathlib.Path | str, *, limit: int,
                         timeout: float = 10) -> bytes:
    """Read one bounded protected regular file without following its final path."""
    require(type(limit) is int and 0 < limit <= 4 * 1024 * 1024,
            "protected file read limit is outside its fixed bound")
    require(type(timeout) in (int, float) and 0 < timeout <= 10,
            "protected file read timeout is outside its fixed bound")
    result = _run_profile_control_helper(
        "protected-read", {"path": str(path), "limit": limit}, timeout=timeout)
    if result.returncode:
        detail = (result.stderr.decode("utf-8", "replace")
                  if isinstance(result.stderr, bytes) else result.stderr or "").strip()
        raise RuntimeError(f"privileged bounded read failed for {pathlib.Path(path).name}: {detail}")
    require(len(result.stdout) <= limit, "privileged protected-file read exceeded its fixed bound")
    return result.stdout


def protected_file_identities(
        paths: list[pathlib.Path | str], *, limit: int = 1024 * 1024,
        timeout: float = 10) -> dict[str, dict[str, int | str]]:
    """Read, hash, and identify up to 64 protected files in one helper call."""
    targets = [str(path) for path in paths]
    require(1 <= len(targets) <= 64 and len(set(targets)) == len(targets),
            "protected file identity batch is empty, oversized, or duplicated")
    require(type(limit) is int and 0 < limit <= 1024 * 1024,
            "protected file identity read limit is outside its fixed bound")
    require(type(timeout) in (int, float) and 0 < timeout <= 10,
            "protected file identity timeout is outside its fixed bound")
    result = _run_profile_control_helper(
        "protected-identities", {"paths": targets, "limit": limit}, timeout=timeout)
    if result.returncode:
        detail = (result.stderr.decode("utf-8", "replace")
                  if isinstance(result.stderr, bytes) else result.stderr or "").strip()
        raise RuntimeError(f"privileged file identity batch failed: {detail}")
    try:
        observed = json.loads(result.stdout)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise RuntimeError("protected file identity batch returned malformed metadata") from error
    require(type(observed) is dict and set(observed) == set(targets),
            "protected file identity batch returned an unsupported path set")
    fields = {"device", "inode", "uid", "gid", "mode", "nlink", "size", "sha256"}
    for identity in observed.values():
        require(type(identity) is dict and set(identity) == fields
                and all(type(identity[key]) is int for key in fields - {"sha256"})
                and isinstance(identity["sha256"], str)
                and re.fullmatch(r"[0-9a-f]{64}", identity["sha256"]) is not None,
                "protected file identity batch returned malformed metadata")
    return observed


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def hosted_runner_guard() -> None:
    require(os.environ.get("GITHUB_ACTIONS") == "true", "not running in GitHub Actions")
    require(os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
            "runner is not GitHub-hosted; refusing hosted profile bootstrap")
    require(os.environ.get("RUNNER_OS") == "Linux" and os.environ.get("RUNNER_ARCH") == "X64",
            "runner is not the expected hosted Linux x64 runner")
    require(os.environ.get("GITHUB_WORKSPACE") == str(REPO),
            "checkout path differs from this script's repository")
    sha = os.environ.get("GITHUB_SHA", "")
    require(SHA_RE.fullmatch(sha) is not None, "GITHUB_SHA is not a full exact commit SHA")
    require(run(["git", "-C", str(REPO), "rev-parse", "HEAD"]).stdout.strip() == sha,
            "checkout does not equal workflow GITHUB_SHA")


def profile_bootstrap_preflight(
        *, paths: tuple[str, ...] = LEGACY_PROVISIONING_PATHS,
        users: tuple[str, ...] = LEGACY_SERVICE_USERS,
        groups: tuple[str, ...] = LEGACY_SERVICE_GROUPS,
        install_parent: pathlib.Path | None = None) -> None:
    """Keep the disposable runner clear of legacy VM and profile install state."""
    install_parent = CI_INSTALL_PARENT if install_parent is None else install_parent
    for raw in paths:
        path = pathlib.Path(raw)
        if raw == LEGACY_SUDOERS_PATH:
            try:
                info = protected_path_lstat(path)
            except RuntimeError as error:
                raise RuntimeError(f"unable to safely inspect legacy VM path: {raw}") from error
            require(info is None,
                    f"preserving pre-existing legacy VM path: {raw}")
            continue
        require(not path.exists() and not path.is_symlink(),
                f"preserving pre-existing legacy VM path: {raw}")
    for name in users:
        try:
            pwd.getpwnam(name)
        except KeyError:
            pass
        else:
            raise RuntimeError(f"preserving pre-existing legacy VM user: {name}")
    for name in groups:
        try:
            grp.getgrnam(name)
        except KeyError:
            pass
        else:
            raise RuntimeError(f"preserving pre-existing legacy VM group: {name}")
    install_path = install_parent / os.environ["GITHUB_SHA"]
    require(not install_path.exists() and not install_path.is_symlink(),
            f"preserving pre-existing profile install: {install_path}")


def parse_journal_cursor(output: str, exit_code: int) -> str:
    """Require a usable systemd journal cursor before starting a diagnostic attempt."""
    match = re.search(r"(?m)^-- cursor: (\S+)\s*$", output)
    require(exit_code == 0 and match is not None,
            "journal cursor unavailable; refusing diagnostic start")
    return match.group(1)


def journal_cursor_command() -> list[str]:
    """Capture a global cursor so a never-before-seen unit still has a boundary."""
    return ["/usr/bin/sudo", "-n", "/usr/bin/journalctl", "--no-pager",
            "--show-cursor", "-n", "0"]


def git_object_bytes(sha: str, source: str) -> bytes:
    require(SHA_RE.fullmatch(sha) is not None, "GITHUB_SHA is not a full exact commit SHA")
    require(source in PINNED_SOURCE_PATHS, f"untrusted pinned source path: {source}")
    result = subprocess.run(["/usr/bin/git", "-C", str(REPO), "show", f"{sha}:{source}"],
                            stdin=subprocess.DEVNULL, capture_output=True, check=False)
    require(result.returncode == 0, f"unable to read pinned Git object path: {source}")
    return result.stdout


def verify_installed_asset(sha: str, destination: str, source: str, mode: int) -> None:
    require(PROFILE_CONTROL_INSTALL_ASSETS.get(destination) == (source, mode),
            f"untrusted protected profile asset path: {destination}")
    expected = git_object_bytes(sha, source)
    info = protected_path_lstat(destination)
    require(info is not None and stat.S_ISREG(info["mode"])
            and info["uid"] == 0 and info["gid"] == 0
            and stat.S_IMODE(info["mode"]) == mode and info["nlink"] == 1,
            f"protected profile asset metadata mismatch: {destination}")
    installed = protected_file_bytes(destination, limit=2 * 1024 * 1024)
    require(installed == expected,
            f"installed profile asset bytes differ from exact candidate: {destination}")


def verify_sudoers_file(destination: str) -> None:
    require(destination in CI_SUDOERS_PATHS, f"untrusted CI sudoers path: {destination}")
    run(["/usr/bin/sudo", "-n", "/usr/sbin/visudo", "-cf", destination])


def verify_profile_control_assets(sha: str) -> None:
    """Verify signed profile outputs through shared protected-path CI primitives."""
    for destination, (source, mode) in PROFILE_CONTROL_INSTALL_ASSETS.items():
        verify_installed_asset(sha, destination, source, mode)
    verify_sudoers_file("/etc/sudoers.d/little-mester-vm-profile-control")
    print("profile_control_install=PASS pinned_bytes=true sudoers=PASS")


def bootstrap_profile_control(sha: str, *, timeout: int = 900) -> None:
    """Enroll fresh-runner development trust only through the public VM CLI."""
    require(SHA_RE.fullmatch(sha) is not None,
            "profile-control bootstrap requires the exact hosted candidate SHA")
    argv = [str(REPO / "lab"), "vm", "bootstrap"]
    child_env = os.environ.copy()
    child_env.setdefault("TERM", "xterm-256color")
    started = time.monotonic()
    pid, master = pty.fork()
    if pid == 0:
        os.execve(argv[0], argv, child_env)
    output = bytearray()
    status = None
    master_eof = False
    approved = False

    def terminate_child() -> None:
        try:
            os.killpg(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        except OSError:
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        try:
            os.waitpid(pid, 0)
        except ChildProcessError:
            pass

    try:
        while time.monotonic() - started < timeout:
            readable, _, _ = select.select([] if master_eof else [master], [], [], 0.1)
            if readable:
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
                        raise RuntimeError("public profile-control bootstrap output exceeded its bound")
                    text = output.decode("utf-8", "replace")
                    for candidate in re.findall(
                            r"Approve profile-control bootstrap for ([0-9a-f]{40})\? \[y/N\] ",
                            text):
                        if candidate != sha:
                            raise RuntimeError(
                                "public profile-control bootstrap prompt differs from the hosted candidate")
                        if not approved:
                            os.write(master, b"y\n")
                            approved = True
                    if "password for " in text.casefold() or "password:" in text.casefold():
                        raise RuntimeError(
                            "public profile-control bootstrap unexpectedly requested a sudo password")
                else:
                    master_eof = True
            if status is None:
                waited, child_status = os.waitpid(pid, os.WNOHANG)
                if waited:
                    status = child_status
            if status is not None and master_eof:
                break
        if status is None or not master_eof:
            raise RuntimeError("public profile-control bootstrap exceeded its fixed deadline")
    except BaseException:
        if status is None:
            terminate_child()
        raise
    finally:
        os.close(master)

    safe_output = STAGE_REPORTING.sanitize_output(bytes(output), limit=12 * 1024)
    print("profile_control_bootstrap_output=BEGIN", flush=True)
    print(safe_output or "[no public CLI output]", flush=True)
    print("profile_control_bootstrap_output=END", flush=True)
    returncode = os.waitstatus_to_exitcode(status)
    require(returncode == 0,
            f"public profile-control bootstrap failed with exit code {returncode}")
    require(approved, "public profile-control bootstrap did not request exact candidate approval")
    verify_profile_control_assets(sha)


    # A nonzero groupadd result is accepted only as a concurrent-create race:
    # the coherent NSS entry just validated is the required evidence.


def main() -> int:
    if sys.argv[1:] == ["--bootstrap-profile-control"]:
        hosted_runner_guard()
        profile_bootstrap_preflight()
        sha = os.environ["GITHUB_SHA"]
        bootstrap_profile_control(sha)
        print("disposable_profile_control_fixture=PASS exact_candidate=true", flush=True)
        return 0
    print("REFUSED: only hosted profile-control bootstrap is supported", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

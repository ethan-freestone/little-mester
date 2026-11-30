#!/usr/bin/env python3
"""Exercise signed named-profile install, real KVM boot/SSH, and graceful stop.

This qualification is intended only for a fresh disposable hosted-KVM runner
after the fixed production installer has enrolled its unprivileged owner.
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import pathlib
import pty
import pwd
import re
import select
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time


REPO = pathlib.Path(__file__).resolve().parent.parent
PROFILE_NAME = "ci-profile"
TRUST_KEY = pathlib.Path("/etc/little-mester-vm/profile-control-trust.pem")
OWNER_RECORD = pathlib.Path("/etc/little-mester-vm/profile-control-owner.json")
CONTROL_HELPER = pathlib.Path("/usr/libexec/little-mester-vm/profile-control")
CONTROL_SUDOERS = pathlib.Path("/etc/sudoers.d/little-mester-vm-profile-control")
SHA_RE = re.compile(r"[0-9a-f]{40}\Z")
PROFILE_STARTED = False
PROFILE_DIAGNOSTIC_NAME = "little-mester-profile-failure-diagnostics.txt"
PROFILE_DIAGNOSTIC_LIMIT = 64 * 1024


def load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load fixed test policy: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


CONTROL = load_module("ci_profile_control", REPO / "lib/vm/profile-control.py")
SINGLETON_CI = load_module("ci_kvm_system_unit", REPO / "tests/ci-kvm-system-unit.py")
STAGE_REPORTING = SINGLETON_CI.STAGE_REPORTING
CI_INSTALL_PREFIX = SINGLETON_CI.CI_INSTALL_PREFIX
CI_INSTALL_PARENT = SINGLETON_CI.CI_INSTALL_PARENT


def run(argv: list[str], *, timeout: int = 60, check: bool = True,
        env: dict[str, str] | None = None, reporter=None, stage: str | None = None,
        progress_interval: float = 0, progress=None) -> subprocess.CompletedProcess:
    result = SINGLETON_CI.run(
        argv, timeout=timeout, check=False, capture=False, stream=True, env=env,
        reporter=reporter, stage=stage, progress_interval=progress_interval,
        progress=progress)
    if check and result.returncode:
        raise RuntimeError(f"command failed ({result.returncode}): {argv[0]}")
    return result


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def timed_run(label: str, argv: list[str], *, timeout: int,
              env: dict[str, str] | None = None, progress=None,
              check: bool = True) -> subprocess.CompletedProcess:
    timer = STAGE_REPORTING.StageTimer()
    with timer.timed_stage(label):
        return run(argv, timeout=timeout, check=check, env=env, reporter=timer,
                   stage=label, progress_interval=15, progress=progress)


def assert_absent(path: pathlib.Path) -> None:
    if SINGLETON_CI.protected_path_lstat(path) is not None:
        raise RuntimeError(f"fresh hosted profile target already exists; preserving it: {path}")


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
    subprocess.run(["/usr/bin/openssl", "genpkey", "-algorithm", "ED25519",
                    "-out", str(private_key)], check=True, stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
    subprocess.run(["/usr/bin/openssl", "pkey", "-in", str(private_key), "-pubout",
                    "-out", str(public_key)], check=True, stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)

    entries = (
        ("lib/vm/profile-control.py", 0o755),
        ("sudoers/little-mester-vm-profile-control", 0o440),
    )
    with bundle_path.open("wb") as output:
        with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for relative, mode in entries:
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
    subprocess.run(["/usr/bin/openssl", "pkeyutl", "-sign", "-rawin", "-inkey",
                    str(private_key), "-in", str(bundle_path), "-out", str(signature_path)],
                   check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=20)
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
                    "profile_interactive_ssh",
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


def cleanup_profile(owner_uid: int, sha: str, *, reporter=None,
                    stage: str = "profile_final_cleanup") -> None:
    instance = CONTROL._instance(PROFILE_NAME, owner_uid, sha)
    unit_file = pathlib.Path("/etc/systemd/system") / instance.vm_unit
    proxy_file = pathlib.Path("/etc/systemd/system") / instance.proxy_unit
    unit_files = {path: SINGLETON_CI.protected_path_lstat(path)
                  for path in (unit_file, proxy_file)}
    for path, info in unit_files.items():
        if info is not None and (not stat.S_ISREG(info["mode"])
                or info["uid"] != 0 or info["gid"] != 0
                or stat.S_IMODE(info["mode"]) != 0o644 or info["nlink"] != 1):
            raise RuntimeError(f"preserving changed profile service unit during cleanup: {path}")
    if all(info is None for info in unit_files.values()):
        print("profile_cleanup=PASS no_profile_unit=true")
        return
    if unit_files[unit_file] is not None or unit_files[proxy_file] is not None:
        owner = pwd.getpwuid(owner_uid)
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": owner.pw_dir,
               "LANG": "C", "LC_ALL": "C", "TERM": "xterm-256color"}
        run([str(REPO / "lab"), "vm", "profile", "down", PROFILE_NAME],
            timeout=90, check=False, env=env, reporter=reporter, stage=stage,
            progress_interval=15 if reporter is not None else 0,
            progress=_profile_shutdown_progress(instance) if reporter is not None else None)
    for unit in (instance.vm_unit, instance.proxy_unit):
        state = SINGLETON_CI.service_state(unit)
        require(state.get("ActiveState") in ("inactive", "failed")
                and state.get("MainPID") == "0",
                f"named profile service remains active after hosted cleanup: {unit}")
    print("profile_cleanup=PASS stopped=true persistent_profile_state=retained")


def _profile_startup_progress(instance):
    last_journal = [-30.0]

    def collect(elapsed: float) -> dict[str, object]:
        fields: dict[str, object] = {"phase": "systemd-start"}
        for label, unit in (("vm", instance.vm_unit), ("proxy", instance.proxy_unit)):
            try:
                state = SINGLETON_CI.service_state(unit, timeout=2)
                fields[f"{label}_state"] = (state.get("ActiveState", "unknown") + "/"
                                             + state.get("SubState", "unknown"))
                if label == "vm":
                    fields["main_pid"] = int(state.get("MainPID", "0"))
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
                fields[f"{label}_state"] = "unavailable"
        if elapsed - last_journal[0] >= 30:
            last_journal[0] = elapsed
            try:
                _rc, output, _truncated = SINGLETON_CI.bounded_diagnostic_command(
                    ["/usr/bin/journalctl", "--no-pager", "-n", "40", "-o", "cat",
                     "-u", instance.vm_unit])
                for line in reversed(output.splitlines()):
                    if not line.startswith("system_vm_stage="):
                        continue
                    try:
                        record = json.loads(line.partition("=")[2])
                    except (TypeError, json.JSONDecodeError):
                        continue
                    if record.get("event") == "PROGRESS" and record.get("label") == "guest_readiness_ssh":
                        fields["guest_phase"] = record.get("phase", "unknown")
                        fields["guest_attempts"] = record.get("attempts", 0)
                        fields["guest_last"] = record.get("last", "unknown")
                        break
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
                fields["guest_phase"] = "journal-unavailable"
        return fields

    return collect


def _profile_shutdown_progress(instance):
    def collect(_elapsed: float) -> dict[str, object]:
        fields: dict[str, object] = {"phase": "systemd-stop"}
        for label, unit in (("vm", instance.vm_unit), ("proxy", instance.proxy_unit)):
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


def report_profile_startup_diagnostics(failure: BaseException | None = None) -> None:
    """Capture fixed, bounded, redacted profile evidence before cleanup."""
    lines: list[str] = [
        "named_profile_failure_diagnostics=BEGIN",
        f"profile_started={'true' if PROFILE_STARTED else 'false'}",
    ]
    if failure is not None:
        message = SINGLETON_CI.sanitize_diagnostic_output(str(failure))
        message = message.replace("\r", " ").replace("\n", " ")[:512]
        lines.append(f"failure_type={type(failure).__name__}")
        lines.append(f"failure_message={message or '[empty]'}")
    if not PROFILE_STARTED and failure is not None:
        # Installation and enrollment failures happen before any profile unit
        # exists. Avoid unrelated host probes, but always leave a useful,
        # minimal artifact for the hosted uploader.
        lines.append("profile_startup_evidence=not-applicable-profile-not-started")
    else:
        try:
            instance = CONTROL._instance(PROFILE_NAME, os.getuid(), os.environ["GITHUB_SHA"])
            properties = (
                "LoadState,ActiveState,SubState,Result,MainPID,ControlPID,ExecMainCode,"
                "ExecMainStatus,ExecMainStartTimestamp,ExecMainExitTimestamp,TimeoutStartUSec,"
                "TimeoutStopUSec,ExecStart,ExecStartPost,ExecStop,User,Group,SupplementaryGroups,"
                "CapabilityBoundingSet,NoNewPrivileges,ProtectSystem,ProtectHome,PrivateTmp,"
                "PrivateDevices,PrivateMounts,ReadOnlyPaths,ReadWritePaths,InaccessiblePaths,"
                "BindPaths,BindReadOnlyPaths,TemporaryFileSystem,RootDirectory,RootImage,"
                "DevicePolicy,DeviceAllow,RestrictAddressFamilies"
            )
            commands = (
                ("profile-unit-properties", ["/usr/bin/systemctl", "show", "--no-pager",
                 f"--property={properties}", instance.vm_unit, instance.proxy_unit]),
                ("profile-unit-status", ["/usr/bin/systemctl", "status", "--no-pager", "--full",
                 instance.vm_unit, instance.proxy_unit]),
                ("profile-journal-and-serial", ["/usr/bin/sudo", "-n", "/usr/bin/journalctl", "--no-pager", "-b",
                 "-u", instance.vm_unit, "-u", instance.proxy_unit, "-n", "120", "-o", "short-iso"]),
                ("ssh-listener", ["/usr/bin/ss", "-ltnH", f"sport = :{instance.ssh_port}"]),
                ("proxy-listener", ["/usr/bin/ss", "-ltnH", f"sport = :{instance.proxy_port}"]),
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


def qualification() -> None:
    assert_kvm()
    sha = os.environ.get("GITHUB_SHA", "")
    require(SHA_RE.fullmatch(sha) is not None, "GITHUB_SHA must be a complete lowercase commit SHA")
    owner_uid = os.getuid()
    owner = pwd.getpwuid(owner_uid)
    candidate = CI_INSTALL_PARENT / sha
    instance = CONTROL._instance(PROFILE_NAME, owner_uid, sha)

    paths = (
        TRUST_KEY, OWNER_RECORD, CONTROL_HELPER, CONTROL_SUDOERS,
        pathlib.Path("/etc/little-mester-vm/profiles"),
        pathlib.Path("/var/lib/little-mester-vm/profiles"),
        pathlib.Path("/run/little-mester-vm-profiles"),
        pathlib.Path("/etc/systemd/system") / instance.vm_unit,
        pathlib.Path("/etc/systemd/system") / instance.proxy_unit,
        pathlib.Path("/var/lib/little-mester-vm/bases") / "04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94",
    )
    for path in paths:
        assert_absent(path)
    assert_absent(candidate)
    for username in (instance.vm_user, instance.proxy_user):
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

    candidate_timer = STAGE_REPORTING.StageTimer()
    with candidate_timer.timed_stage("profile_candidate_install"):
        SINGLETON_CI.install_pinned_candidate(
            sha, timeout=180,
            command_runner=lambda argv, **options: run(
                argv, reporter=candidate_timer, stage="profile_candidate_install",
                progress_interval=15, **options))
        candidate_info = SINGLETON_CI.protected_path_lstat(candidate)
        require(candidate_info is not None and stat.S_ISDIR(candidate_info["mode"])
                and candidate_info["uid"] == 0 and candidate_info["gid"] == 0
                and stat.S_IMODE(candidate_info["mode"]) == 0o755,
                "owner candidate installer did not publish the protected pinned runtime")
        print(f"profile_candidate_install=PASS sha={sha} owner={owner.pw_name}", flush=True)

    # Enroll the owner and install fixed host prerequisites through the same
    # production installer used by the singleton acceptance path. This job has
    # its own fresh runner, so it cannot rely on the default-instance job.
    timed_run("profile_host_enrollment",
              ["/usr/bin/sudo", "-n", str(candidate / "tools/vm-system-install")], timeout=300)
    print("profile_host_enrollment=PASS installer=production-vm-system-install", flush=True)

    started = False
    with tempfile.TemporaryDirectory(prefix="lm-profile-signing-",
                                     dir=os.environ.get("RUNNER_TEMP")) as raw_temp:
        temp = pathlib.Path(raw_temp)
        with STAGE_REPORTING.StageTimer().timed_stage("profile_signature"):
            _, public_key, bundle, signature = create_signed_bundle(sha, temp)
        control_timer = STAGE_REPORTING.StageTimer()
        with control_timer.timed_stage("profile_control_install"):
            run(["/usr/bin/sudo", "-n", "/usr/bin/install", "-o", "root", "-g", "root",
                 "-m", "0644", str(public_key), str(TRUST_KEY)], timeout=15,
                reporter=control_timer, stage="profile_control_install", progress_interval=15)
            run(["/usr/bin/sudo", "-n", "/usr/bin/python3", "-I",
                 str(candidate / "tools/vm-system-install"), "--install-profile-control",
                 "--bundle", str(bundle), "--signature", str(signature)], timeout=90,
                reporter=control_timer, stage="profile_control_install", progress_interval=15)
            SINGLETON_CI.verify_profile_control_assets(sha)
        print("profile_control_signature=PASS signature=ephemeral-ed25519 key=runner-only", flush=True)

        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": owner.pw_dir,
               "LANG": "C", "LC_ALL": "C", "TERM": "xterm-256color"}
        timed_run("profile_install",
                  [str(REPO / "lab"), "vm", "profile", "install", PROFILE_NAME,
                   "--prefix", str(CI_INSTALL_PREFIX)], timeout=600, env=env)
        mapping_path = pathlib.Path("/etc/little-mester-vm/profiles") / PROFILE_NAME / "profile.json"
        mapping = json.loads(SINGLETON_CI.protected_file_bytes(mapping_path, limit=1024 * 1024))
        require(mapping.get("state") == "ready" and mapping.get("transaction") is None
                and mapping.get("runtime", {}).get("sha") == sha
                and mapping.get("provisioning", {}).get("artifacts", {}).get("disk", {}).get("virtual_size")
                == 64 * 1024**3,
                "named profile did not publish a ready mapping pinned to the exact candidate")
        print("profile_install=PASS mapping=v2 state=ready sparse_overlay=64GiB", flush=True)

        # Let the real profile services exercise shared launch preparation:
        # profile up starts the proxy and opens the pinned assets as the actual
        # QEMU identity inside the installed systemd unit before exec.
        global PROFILE_STARTED
        PROFILE_STARTED = True
        startup_timer = STAGE_REPORTING.StageTimer()
        with startup_timer.timed_stage("profile_vm_start_readiness"):
            run([str(REPO / "lab"), "vm", "profile", "up", PROFILE_NAME],
                timeout=1050, env=env, reporter=startup_timer,
                stage="profile_vm_start_readiness", progress_interval=15,
                progress=_profile_startup_progress(instance))
        timed_run("profile_status",
                  [str(REPO / "lab"), "vm", "profile", "status", PROFILE_NAME],
                  timeout=30, env=env)
        ssh_timer = STAGE_REPORTING.StageTimer()
        with ssh_timer.timed_stage("profile_interactive_ssh"):
            pty_ssh(env, reporter=ssh_timer)
        print("profile_ssh=PASS strict_host_key_pinned_interactive_session=true", flush=True)
        timed_run("profile_graceful_shutdown",
                  [str(REPO / "lab"), "vm", "profile", "down", PROFILE_NAME],
                  timeout=90, env=env, progress=_profile_shutdown_progress(instance))

        states = []
        for unit in (instance.vm_unit, instance.proxy_unit):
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
        PROFILE_STARTED = False
        print("profile_down=PASS systemd_stopped=true persistent_disk_and_seed=retained", flush=True)

    print("named_profile_kvm_qualification=PASS path=signed-install/install/up/ssh/down kvm=real")


def main() -> int:
    sha = os.environ.get("GITHUB_SHA", "")
    if not SHA_RE.fullmatch(sha):
        print("profile qualification requires GITHUB_SHA", file=sys.stderr)
        return 2
    if sys.argv[1:] == ["--cleanup"]:
        try:
            cleanup_timer = STAGE_REPORTING.StageTimer()
            with cleanup_timer.timed_stage("profile_final_cleanup"):
                cleanup_profile(os.getuid(), sha, reporter=cleanup_timer)
            return 0
        except BaseException as error:  # noqa: BLE001 - cleanup is an explicit hosted gate
            detail = SINGLETON_CI.sanitize_diagnostic_output(str(error))[:500]
            print(f"profile_cleanup=FAIL error={type(error).__name__}: {detail}",
                  file=sys.stderr, flush=True)
            return 1
    if sys.argv[1:]:
        print("unsupported hosted profile qualification argument", file=sys.stderr)
        return 2
    try:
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
            try:
                cleanup_timer = STAGE_REPORTING.StageTimer()
                with cleanup_timer.timed_stage("profile_final_cleanup"):
                    cleanup_profile(os.getuid(), sha, reporter=cleanup_timer)
            except BaseException as error:  # noqa: BLE001
                detail = SINGLETON_CI.sanitize_diagnostic_output(str(error))[:500]
                print(f"profile_cleanup=FAIL error={type(error).__name__}: {detail}",
                      file=sys.stderr, flush=True)


if __name__ == "__main__":
    raise SystemExit(main())

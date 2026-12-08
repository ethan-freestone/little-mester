#!/usr/bin/env python3
"""Temporary bounded A/B/C procfs mount probe for one named-profile PR."""

from __future__ import annotations

import os
import pathlib
import re
import signal
import subprocess
import sys

CASES = {"A": ("yes", False), "B": ("no", False), "C": ("yes", True)}
PREFIX = "lm-proc-abc"
SUDO = "/usr/bin/sudo"
SYSTEMCTL = "/usr/bin/systemctl"
SYSTEMD_RUN = "/usr/bin/systemd-run"
TIMEOUT = "/usr/bin/timeout"
UNSHARE = "/usr/bin/unshare"
MOUNT = "/usr/bin/mount"
ENV = "/usr/bin/env"
LOG_LIMIT = 8192


class Cancelled(Exception):
    def __init__(self, signum: int):
        self.signum = signum


def _on_signal(signum: int, _frame) -> None:
    raise Cancelled(signum)


def _context() -> tuple[str, str]:
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "")
    if not re.fullmatch(r"[0-9]{1,20}", run_id):
        raise ValueError("GITHUB_RUN_ID is missing or malformed")
    if not re.fullmatch(r"[1-9][0-9]{0,3}", attempt):
        raise ValueError("GITHUB_RUN_ATTEMPT is missing or malformed")
    return run_id, attempt


def _unit(context: tuple[str, str], case: str) -> str:
    return f"{PREFIX}-{context[0]}-{context[1]}-{case.lower()}.service"


def _description(context: tuple[str, str], case: str) -> str:
    return f"{PREFIX}:{context[0]}:{context[1]}:{case}"


def _run(argv: list[str], timeout: int = 8) -> tuple[int, str, bool]:
    try:
        result = subprocess.run(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace",
            timeout=timeout, check=False)
    except subprocess.TimeoutExpired as error:
        output = error.stdout or ""
        if isinstance(output, bytes):
            output = output.decode("utf-8", errors="replace")
        return 124, output, True
    except OSError as error:
        return 127, f"{type(error).__name__}: {error}", False
    return result.returncode, result.stdout or "", False


def _show(context: tuple[str, str], case: str) -> tuple[int, dict[str, str]]:
    keys = ("LoadState", "ActiveState", "SubState", "MainPID", "ControlPID", "Description")
    rc, output, _timed_out = _run([
        SUDO, "-n", "--", SYSTEMCTL, "--no-pager", "show",
        *(f"--property={key}" for key in keys), _unit(context, case),
    ])
    state = {}
    for line in output.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            if key in keys:
                state[key] = value
    if rc == 0 and ("LoadState" not in state or
                    (state.get("LoadState") == "loaded" and any(k not in state for k in keys))):
        return 1, state
    return rc, state


def _systemctl(context: tuple[str, str], *args: str, timeout: int = 10) -> int:
    rc, _output, _timed_out = _run(
        [SUDO, "-n", "--", SYSTEMCTL, "--no-pager", *args], timeout)
    return rc


def _owned(context: tuple[str, str], case: str, state: dict[str, str]) -> bool:
    return state.get("LoadState") == "loaded" and state.get("Description") == _description(context, case)


def _stopped(state: dict[str, str]) -> bool:
    return (state.get("LoadState") == "not-found" or
            (state.get("LoadState") == "loaded" and state.get("ActiveState") == "inactive"
             and state.get("SubState") == "dead" and state.get("MainPID") == "0"
             and state.get("ControlPID") == "0"))


def _cleanup(context: tuple[str, str], case: str) -> bool:
    name = _unit(context, case)
    rc, state = _show(context, case)
    if rc != 0:
        print(f"PROC_ABC cleanup case={case} result=UNVERIFIED reason=state-query", flush=True)
        return False
    if state.get("LoadState") == "not-found":
        print(f"PROC_ABC cleanup case={case} result=PASS state=not-found", flush=True)
        return True
    if not _owned(context, case, state):
        print(f"PROC_ABC cleanup case={case} result=REFUSED reason=foreign-unit", flush=True)
        return False

    _systemctl(context, "stop", name, timeout=10)
    rc, state = _show(context, case)
    if rc != 0:
        print(f"PROC_ABC cleanup case={case} result=UNVERIFIED reason=post-stop-query", flush=True)
        return False
    if state.get("LoadState") == "not-found":
        print(f"PROC_ABC cleanup case={case} result=PASS state=not-found", flush=True)
        return True
    if not _owned(context, case, state):
        print(f"PROC_ABC cleanup case={case} result=REFUSED reason=identity-changed", flush=True)
        return False
    if not _stopped(state):
        _systemctl(context, "kill", "--kill-who=all", "--signal=KILL", name, timeout=5)
        _systemctl(context, "stop", name, timeout=10)
        rc, state = _show(context, case)
        if rc != 0:
            print(f"PROC_ABC cleanup case={case} result=UNVERIFIED reason=post-kill-query", flush=True)
            return False
        if state.get("LoadState") == "not-found":
            print(f"PROC_ABC cleanup case={case} result=PASS state=not-found after=kill", flush=True)
            return True
        if not _owned(context, case, state):
            print(f"PROC_ABC cleanup case={case} result=REFUSED reason=identity-changed", flush=True)
            return False
    if state.get("ActiveState") == "failed" and state.get("MainPID") == "0":
        _systemctl(context, "reset-failed", name, timeout=10)
        rc, state = _show(context, case)
        if rc != 0:
            print(f"PROC_ABC cleanup case={case} result=UNVERIFIED reason=post-reset-query", flush=True)
            return False
        if state.get("LoadState") == "not-found":
            print(f"PROC_ABC cleanup case={case} result=PASS state=not-found after=reset", flush=True)
            return True
        if not _owned(context, case, state):
            print(f"PROC_ABC cleanup case={case} result=REFUSED reason=identity-changed", flush=True)
            return False
    ok = _stopped(state)
    print(f"PROC_ABC cleanup case={case} result={'PASS' if ok else 'FAIL'} "
          f"state={state.get('ActiveState', 'unknown')}", flush=True)
    return ok


def _cleanup_all(context: tuple[str, str]) -> bool:
    results = [_cleanup(context, case) for case in CASES]
    return all(results)


def _preflight(context: tuple[str, str]) -> bool:
    required = (SUDO, SYSTEMCTL, SYSTEMD_RUN, TIMEOUT, UNSHARE, MOUNT, ENV, sys.executable)
    missing = [path for path in required if not os.path.isfile(path) or not os.access(path, os.X_OK)]
    if missing:
        print(f"PROC_ABC overall=PRECHECK_FAILED missing={','.join(missing)}", flush=True)
        return False
    if os.geteuid() == 0:
        print("PROC_ABC overall=PRECHECK_FAILED reason=outer-process-is-root", flush=True)
        return False
    rc, _output, _timeout = _run([SUDO, "-n", "--", "/usr/bin/true"], 5)
    if rc != 0:
        print("PROC_ABC overall=PRECHECK_FAILED reason=noninteractive-sudo", flush=True)
        return False
    rc, version, _timeout = _run([SUDO, "-n", "--", SYSTEMCTL, "--version"], 5)
    if rc != 0:
        print("PROC_ABC overall=PRECHECK_FAILED reason=systemd-tools", flush=True)
        return False
    first_line = version.splitlines()[0] if version.splitlines() else "unknown"
    print(f"PROC_ABC runner=ubuntu-24.04 kernel={os.uname().release} systemd={first_line} "
          "service_identity=default-root scope=reduced-diagnostic "
          "production_equivalence=false exact_errno=not-captured", flush=True)
    for case in CASES:
        rc, state = _show(context, case)
        if rc != 0:
            print(f"PROC_ABC overall=PRECHECK_FAILED reason=unit-state case={case}", flush=True)
            return False
        if state.get("LoadState") == "not-found":
            continue
        if not _owned(context, case, state) or not _cleanup(context, case):
            print(f"PROC_ABC overall=PRECHECK_FAILED reason=unit-name-collision case={case}", flush=True)
            return False
        rc, state = _show(context, case)
        if rc != 0 or state.get("LoadState") != "not-found":
            print(f"PROC_ABC overall=PRECHECK_FAILED reason=stale-unit-remains case={case}", flush=True)
            return False
    print("PROC_ABC precheck=PASS", flush=True)
    return True


def _argv(context: tuple[str, str], case: str) -> list[str]:
    protect, _subset = CASES[case]
    name = _unit(context, case)
    script = str(pathlib.Path(__file__).resolve())
    return [
        TIMEOUT, "--signal=TERM", "--kill-after=5s", "40s", SUDO, "-n", "--", SYSTEMD_RUN,
        f"--unit={name}", f"--description={_description(context, case)}",
        "--wait", "--pipe", "--collect", "--quiet", "--property=Type=exec",
        "--property=Restart=no", "--property=RuntimeMaxSec=20s",
        "--property=TimeoutStartSec=10s", "--property=TimeoutStopSec=5s",
        "--property=KillMode=control-group", "--property=SendSIGKILL=yes",
        f"--property=ProtectKernelTunables={protect}", "--", ENV, "-i",
        "PATH=/usr/bin:/bin", "LC_ALL=C", sys.executable, "-I", script, "service", case,
    ]


def _phase_rc(output: str, case: str, phase: str) -> int | None:
    match = re.search(rf"^PROC_ABC case={case} phase={phase} rc=([0-9]+)$", output, re.MULTILINE)
    return int(match.group(1)) if match else None


def _classify(case: str, rc: int, output: str, timed_out: bool) -> tuple[str, int | None]:
    timeout = timed_out or rc in (124, 137, 143)
    if f"PROC_ABC case={case} phase=SERVICE_ENTERED" not in output:
        return ("TIMEOUT" if timeout else "SYSTEMD_SETUP_FAILED", None)
    if f"PROC_ABC case={case} phase=NAMESPACE_ENTERED" not in output:
        return ("TIMEOUT" if timeout else "UNSHARE_FAILED_BEFORE_NAMESPACE_ENTRY", None)
    propagation = _phase_rc(output, case, "PROPAGATION_RESULT")
    if propagation is None:
        return ("TIMEOUT" if timeout else "INCOMPLETE", None)
    if propagation != 0:
        return "PROPAGATION_FAILED", None
    begin = f"PROC_ABC case={case} phase=PROC_MOUNT_BEGIN"
    if begin not in output:
        return ("TIMEOUT" if timeout else "INCOMPLETE", None)
    mount_rc = _phase_rc(output, case, "PROC_MOUNT_RESULT")
    if mount_rc is None:
        return ("TIMEOUT" if timeout else "INCOMPLETE", None)
    if mount_rc == 0:
        return "MOUNT_SUCCEEDED", mount_rc
    mount_output = output.split(begin, 1)[1].split(
        f"PROC_ABC case={case} phase=PROC_MOUNT_RESULT rc={mount_rc}", 1)[0]
    if re.search(r"permission denied|operation not permitted|\beperm\b",
                 mount_output, re.IGNORECASE):
        return "MOUNT_PERMISSION_DENIED", mount_rc
    return "MOUNT_OTHER_FAILURE", mount_rc


def _run_case(context: tuple[str, str], case: str) -> tuple[int, str, bool]:
    return _run(_argv(context, case), 48)


def _service(case: str) -> int:
    print(f"PROC_ABC case={case} phase=SERVICE_ENTERED", flush=True)
    script = str(pathlib.Path(__file__).resolve())
    try:
        child = subprocess.run([
            UNSHARE, "--user", "--map-root-user", "--mount", "--pid", "--fork",
            sys.executable, "-I", script, "namespace", case,
        ], stdin=subprocess.DEVNULL, check=False)
    except OSError as error:
        print(f"unshare exec failed: {type(error).__name__}", file=sys.stderr, flush=True)
        return 127
    print(f"PROC_ABC case={case} phase=SERVICE_RESULT rc={child.returncode}", flush=True)
    return child.returncode


def _namespace(case: str) -> int:
    print(f"PROC_ABC case={case} phase=NAMESPACE_ENTERED", flush=True)
    try:
        private = subprocess.run([MOUNT, "--make-rprivate", "/"],
                                 stdin=subprocess.DEVNULL, check=False)
    except OSError:
        print(f"PROC_ABC case={case} phase=PROPAGATION_EXEC_FAILED", flush=True)
        return 127
    print(f"PROC_ABC case={case} phase=PROPAGATION_RESULT rc={private.returncode}", flush=True)
    if private.returncode != 0:
        return private.returncode
    print(f"PROC_ABC case={case} phase=PROC_MOUNT_BEGIN", flush=True)
    mount = [MOUNT, "-t", "proc"]
    if CASES[case][1]:
        mount.extend(("-o", "subset=pid"))
    mount.extend(("proc", "/proc"))
    try:
        result = subprocess.run(mount, stdin=subprocess.DEVNULL, check=False)
    except OSError:
        print(f"PROC_ABC case={case} phase=PROC_MOUNT_EXEC_FAILED", flush=True)
        return 127
    print(f"PROC_ABC case={case} phase=PROC_MOUNT_RESULT rc={result.returncode}", flush=True)
    return result.returncode


def _log(case: str, output: str) -> None:
    data = output.encode("utf-8", errors="replace")
    if len(data) > LOG_LIMIT:
        data = b"[earlier output truncated]\n" + data[-LOG_LIMIT:]
    print(f"PROC_ABC case={case} log_begin", flush=True)
    print(data.decode("utf-8", errors="replace").rstrip() or "[no output]", flush=True)
    print(f"PROC_ABC case={case} log_end", flush=True)


def _experiment(context: tuple[str, str]) -> int:
    handlers = {s: signal.signal(s, _on_signal) for s in (signal.SIGINT, signal.SIGTERM)}
    complete = False
    cleanup_ok = True
    exit_code = 1
    try:
        if _preflight(context):
            complete = True
            print("case protect_kernel_tunables proc_options outer_rc mount_rc result cleanup",
                  flush=True)
            for case, (protect, subset) in CASES.items():
                rc, output, timed_out = _run_case(context, case)
                result, mount_rc = _classify(case, rc, output, timed_out)
                _log(case, output)
                case_cleanup = _cleanup(context, case)
                cleanup_ok = cleanup_ok and case_cleanup
                if (mount_rc is None or rc != mount_rc or timed_out
                        or rc in (124, 137, 143) or not case_cleanup):
                    complete = False
                print(f"{case} {protect} {'subset=pid' if subset else 'default'} {rc} "
                      f"{mount_rc if mount_rc is not None else 'NOT_REACHED'} {result} "
                      f"{'PASS' if case_cleanup else 'FAIL'}", flush=True)
            exit_code = 0 if complete else 1
    except Cancelled as error:
        complete = False
        exit_code = 128 + error.signum
        print(f"PROC_ABC interrupted signal={error.signum}", flush=True)
    finally:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        cleanup_ok = _cleanup_all(context) and cleanup_ok
        print(f"PROC_ABC overall={'COMPLETE' if complete and cleanup_ok else 'INCONCLUSIVE'} "
              f"cleanup={'PASS' if cleanup_ok else 'FAIL'}", flush=True)
        if not cleanup_ok:
            exit_code = 1
        for s, handler in handlers.items():
            signal.signal(s, handler)
    return exit_code


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) == 2 and args[0] in ("service", "namespace") and args[1] in CASES:
        return _service(args[1]) if args[0] == "service" else _namespace(args[1])
    if len(args) != 1 or args[0] not in ("run", "cleanup"):
        print("usage: ci-workspace-proc-mount-abc.py {run|cleanup}", file=sys.stderr)
        return 2
    try:
        context = _context()
    except ValueError as error:
        print(f"PROC_ABC overall=PRECHECK_FAILED error={error}", flush=True)
        return 1
    if args[0] == "cleanup":
        old = {s: signal.signal(s, signal.SIG_IGN) for s in (signal.SIGINT, signal.SIGTERM)}
        try:
            ok = _cleanup_all(context)
        finally:
            for s, handler in old.items():
                signal.signal(s, handler)
        print(f"PROC_ABC cleanup_step={'PASS' if ok else 'FAIL'}", flush=True)
        return 0 if ok else 1
    return _experiment(context)


if __name__ == "__main__":
    raise SystemExit(main())

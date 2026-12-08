#!/usr/bin/env python3
"""Temporary bounded A/B/C procfs mount probe for one named-profile PR."""

from __future__ import annotations

import errno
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
ENV = "/usr/bin/env"
LOG_LIMIT = 8192
CHILD_CODE = r'''import ctypes, errno, sys

case = sys.argv[1]
print(f"PROC_ABC case={case} phase=CHILD_INTERPRETER_STARTED", flush=True)
if case not in ("A", "B", "C"):
    raise SystemExit(2)

libc = ctypes.CDLL(None, use_errno=True)
mount = libc.mount
mount.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                  ctypes.c_ulong, ctypes.c_char_p)
mount.restype = ctypes.c_int

def call_mount(source, target, filesystem, flags, data):
    ctypes.set_errno(0)
    result = mount(source, target, filesystem, flags, data)
    error = ctypes.get_errno() if result == -1 else 0
    symbol = errno.errorcode.get(error, "OK" if error == 0 else "UNKNOWN")
    return result, error, symbol

MS_REC = 16384
MS_PRIVATE = 1 << 18
propagation = call_mount(None, b"/", None, MS_REC | MS_PRIVATE, None)
print(f"PROC_ABC case={case} phase=PROPAGATION_RESULT result={propagation[0]} "
      f"errno={propagation[1]} errno_symbol={propagation[2]}", flush=True)
if propagation[0] != 0:
    raise SystemExit(1)

print(f"PROC_ABC case={case} phase=PROC_MOUNT_BEGIN", flush=True)
data = b"subset=pid" if case == "C" else None
mounted = call_mount(b"proc", b"/proc", b"proc", 0, data)
print(f"PROC_ABC case={case} phase=PROC_MOUNT_RESULT result={mounted[0]} "
      f"errno={mounted[1]} errno_symbol={mounted[2]}", flush=True)
raise SystemExit(0 if mounted[0] == 0 else 1)
'''
NAMESPACE_BOOTSTRAP = (
    "printf 'PROC_ABC case=%s phase=NAMESPACE_CREATED\\n' \"$3\"; "
    "exec \"$1\" -I -c \"$2\" \"$3\""
)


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
    required = (SUDO, SYSTEMCTL, SYSTEMD_RUN, TIMEOUT, UNSHARE, ENV, sys.executable)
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
    print(f"PROC_ABC runner=ubuntu-26.04 kernel={os.uname().release} systemd={first_line} "
          "service_identity=default-root scope=reduced-diagnostic "
          "production_equivalence=false exact_errno=captured", flush=True)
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


def _unshare_argv(case: str) -> list[str]:
    return [
        UNSHARE, "--user", "--map-root-user", "--mount", "--pid", "--fork",
        "/bin/sh", "-c", NAMESPACE_BOOTSTRAP, "proc-abc-bootstrap",
        sys.executable, CHILD_CODE, case,
    ]


def _phase_syscall(output: str, case: str, phase: str
                   ) -> tuple[int, int, str] | None:
    match = re.search(
        rf"^PROC_ABC case={case} phase={phase} result=(-?[0-9]+) "
        r"errno=([0-9]+) errno_symbol=([A-Z][A-Z0-9_]*)$",
        output, re.MULTILINE)
    if not match:
        return None
    return int(match.group(1)), int(match.group(2)), match.group(3)


def _classify(case: str, rc: int, output: str, timed_out: bool
              ) -> tuple[str, str | None, int | None, int | None, str | None]:
    timeout = timed_out or rc in (124, 137, 143)
    if f"PROC_ABC case={case} phase=SERVICE_ENTERED" not in output:
        return ("TIMEOUT" if timeout else "SYSTEMD_SETUP_FAILED", None, None, None, None)
    if f"PROC_ABC case={case} phase=NAMESPACE_CREATED" not in output:
        return ("TIMEOUT" if timeout else "NAMESPACE_CREATION_FAILED",
                None, None, None, None)
    if f"PROC_ABC case={case} phase=CHILD_INTERPRETER_STARTED" not in output:
        return ("TIMEOUT" if timeout else "CHILD_INTERPRETER_START_FAILED",
                None, None, None, None)
    propagation = _phase_syscall(output, case, "PROPAGATION_RESULT")
    if propagation is None:
        return ("TIMEOUT" if timeout else "INCOMPLETE", None, None, None, None)
    if propagation[0] != 0:
        return ("PROPAGATION_FAILED", "PROPAGATION", *propagation)
    begin = f"PROC_ABC case={case} phase=PROC_MOUNT_BEGIN"
    if begin not in output:
        return ("TIMEOUT" if timeout else "INCOMPLETE", None, None, None, None)
    mounted = _phase_syscall(output, case, "PROC_MOUNT_RESULT")
    if mounted is None:
        return ("TIMEOUT" if timeout else "INCOMPLETE", None, None, None, None)
    if mounted[0] == 0:
        result = "MOUNT_SUCCEEDED"
    elif mounted[1] in (errno.EPERM, errno.EACCES):
        result = "MOUNT_PERMISSION_ERRNO"
    else:
        result = "MOUNT_OTHER_ERRNO"
    return (result, "PROC_MOUNT", *mounted)


def _run_case(context: tuple[str, str], case: str) -> tuple[int, str, bool]:
    return _run(_argv(context, case), 48)


def _service(case: str) -> int:
    print(f"PROC_ABC case={case} phase=SERVICE_ENTERED", flush=True)
    try:
        child = subprocess.run(_unshare_argv(case), stdin=subprocess.DEVNULL, check=False)
    except OSError as error:
        print(f"unshare exec failed: {type(error).__name__}", file=sys.stderr, flush=True)
        return 127
    print(f"PROC_ABC case={case} phase=SERVICE_RESULT rc={child.returncode}", flush=True)
    return child.returncode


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
            print("case protect_kernel_tunables proc_options outer_rc syscall_phase "
                  "syscall_result syscall_errno errno_symbol result cleanup", flush=True)
            for case, (protect, subset) in CASES.items():
                rc, output, timed_out = _run_case(context, case)
                result, syscall_phase, syscall_result, syscall_errno, errno_symbol = _classify(
                    case, rc, output, timed_out)
                _log(case, output)
                case_cleanup = _cleanup(context, case)
                cleanup_ok = cleanup_ok and case_cleanup
                if (syscall_phase != "PROC_MOUNT" or syscall_result is None
                        or syscall_errno is None or timed_out or rc in (124, 137, 143)
                        or not case_cleanup):
                    complete = False
                print(f"{case} {protect} {'subset=pid' if subset else 'default'} {rc} "
                      f"{syscall_phase or 'NOT_REACHED'} "
                      f"{syscall_result if syscall_result is not None else 'NOT_REACHED'} "
                      f"{syscall_errno if syscall_errno is not None else 'NOT_REACHED'} "
                      f"{errno_symbol or 'NOT_REACHED'} {result} "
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
    if len(args) == 2 and args[0] == "service" and args[1] in CASES:
        return _service(args[1])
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

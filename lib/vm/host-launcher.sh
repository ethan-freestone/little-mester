#!/usr/bin/env bash
# Shared host-only policy and direct-guest smoke lifecycle.
# This file never reads workspace config or authority from environment vars.

set -euo pipefail

VM_HOST_CPU_COUNT=2
VM_HOST_MEMORY_MIB=4096
VM_HOST_DISK_GIB=24
VM_HOST_DOWNLOAD_TIMEOUT=300
VM_HOST_BOOT_TIMEOUT=300
VM_HOST_PROVISION_TIMEOUT=5400
VM_HOST_PROVIDER_TIMEOUT=300
VM_HOST_DOCKER_TIMEOUT=180
VM_HOST_CONTROL_TIMEOUT=30
VM_HOST_TOTAL_TIMEOUT=8400
VM_HOST_LOG_LIMIT_BYTES=1048576
VM_HOST_GUEST_OUTPUT_LIMIT_BYTES=65536
VM_HOST_SSH_KEY_LIMIT_BYTES=16384
VM_HOST_PROCESS_STOP_GRACE_MS=11000
VM_HOST_PROCESS_KILL_SETTLE_MS=2000
VM_HOST_MAX_RETAINED_RUNS=8
VM_HOST_WORKSPACE_MAX_BYTES=8589934592
VM_HOST_BROWSER_AUTH_TIMEOUT=600
VM_HOST_VIRTIOFS_ALLOCATED=0
VM_HOST_IMAGE_URL='https://cloud-images.ubuntu.com/releases/resolute/release-20261129/ubuntu-26.04-server-cloudimg-amd64.img'
VM_HOST_IMAGE_SHA256='28e6cfe70a195c262710462f8047639f7948b48adcb4a3f1417fe1a53850ab6d'
VM_HOST_DOCKER_IMAGE='busybox:1.36.1'
VM_HOST_TRUSTED_PATH='/usr/sbin:/usr/bin:/sbin:/bin'
VM_HOST_VIRTIOFSD_PATHS=(/usr/lib/virtiofsd /usr/libexec/virtiofsd /usr/lib/qemu/virtiofsd)
VM_HOST_VIRTIOFSD_EXECUTABLE=''
VM_HOST_DEBUG=0

vm_host_error() {
  printf 'REFUSED: %s\n' "$1" >&2
  return 1
}

vm_host_resource_limits() {
  printf '{"cpus":%s,"memory_mib":%s,"disk_gib":%s,"download_timeout_seconds":%s,"startup_timeout_seconds":%s,"provisioning_timeout_seconds":%s,"provider_timeout_seconds":%s,"docker_timeout_seconds":%s,"ssh_control_timeout_seconds":%s,"total_timeout_seconds":%s}\n' \
    "$VM_HOST_CPU_COUNT" "$VM_HOST_MEMORY_MIB" "$VM_HOST_DISK_GIB" \
    "$VM_HOST_DOWNLOAD_TIMEOUT" "$VM_HOST_BOOT_TIMEOUT" "$VM_HOST_PROVISION_TIMEOUT" \
    "$VM_HOST_PROVIDER_TIMEOUT" "$VM_HOST_DOCKER_TIMEOUT" "$VM_HOST_CONTROL_TIMEOUT" \
    "$VM_HOST_TOTAL_TIMEOUT"
}

vm_host_qemu_network_args() {
  local ssh_port="${1:-}" proxy_port="${2:-}"
  [[ "$ssh_port" =~ ^[0-9]{1,5}$ && "$proxy_port" =~ ^[0-9]{1,5}$ ]] || return 2
  (( ssh_port >= 1024 && ssh_port <= 65535 && proxy_port >= 1024 && proxy_port <= 65535 )) || return 2
  python3 -I "$VM_HOST_SCRIPT_ROOT/lib/vm/parent-qemu.py" --netdev \
    --ssh-port "$ssh_port" --proxy-port "$proxy_port" --restricted
}

vm_host_require_kvm() {
  [[ -c /dev/kvm && -r /dev/kvm && -w /dev/kvm ]] || {
    vm_host_error 'host KVM is unavailable or not readable/writable at /dev/kvm; refusing TCG/nested fallback'
    return 1
  }
}

vm_host_validate_workspace() {
  local selected="${1:-}" install_root="${2:-}" state_root="${3:-}" runtime_root="${4:-}"
  [[ -n "$selected" && -n "$install_root" && -n "$state_root" ]] || {
    vm_host_error 'workspace and trusted install/state roots are required'
    return 1
  }
  python3 -I - "$selected" "$install_root" "$state_root" "$runtime_root" <<'PY'
import os
import pathlib
import pwd
import sys

raw, install_raw, state_raw, runtime_raw = sys.argv[1:]
uid = os.getuid()
def fail(message):
    print(f"REFUSED: {message}", file=sys.stderr)
    raise SystemExit(1)

try:
    path = pathlib.Path(raw)
    if not path.is_absolute():
        path = pathlib.Path.cwd() / path
    normalized = pathlib.Path(os.path.abspath(path))
    resolved = path.resolve(strict=True)
    if str(normalized) != str(resolved):
        fail("workspace path contains a symlink or non-canonical component")
    info = resolved.stat(follow_symlinks=False)
except (OSError, RuntimeError):
    fail("workspace must be an existing canonical directory")
if not resolved.is_dir():
    fail("workspace is not a directory")
if info.st_uid != uid:
    fail("workspace must be owned by the invoking host user")
if resolved == pathlib.Path("/"):
    fail("filesystem root cannot be exported")
try:
    home = pathlib.Path(pwd.getpwuid(uid).pw_dir).resolve(strict=True)
except (KeyError, OSError):
    fail("cannot resolve invoking host account home")
if resolved == home:
    fail("the complete host home directory cannot be exported")

def canon(raw_path):
    path = pathlib.Path(raw_path)
    if not path.is_absolute():
        path = pathlib.Path.cwd() / path
    return pathlib.Path(os.path.abspath(path))

install = canon(install_raw)
state = canon(state_raw)
runtime = canon(runtime_raw) if runtime_raw else pathlib.Path(f"/run/user/{uid}")
for label, protected in (
    ("trusted installation", install),
    ("private runtime state", state),
    ("private short-socket runtime root", runtime),
):
    if resolved == protected or resolved in protected.parents or protected in resolved.parents:
        fail(f"workspace overlaps {label}")
print(resolved)
PY
}

vm_host_validate_model() {
  local model="${1:-}"
  [[ "$model" =~ ^openai/[A-Za-z0-9._-]{1,100}(#[A-Za-z0-9._-]{1,32})?$ ]] || {
    vm_host_error 'model must be an OpenAI model ID of the form openai/<model>'
    return 1
  }
}

vm_host_account_home() {
  python3 -I -c 'import os,pathlib,pwd; print(pathlib.Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True))'
}

vm_host_prepare_state_root() {
  python3 -I - "$1" <<'PY'
import os, pathlib, stat, sys

home = pathlib.Path(sys.argv[1]).resolve(strict=True)
uid = os.getuid()
flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
fd = os.open(home, flags)
try:
    info = os.fstat(fd)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise SystemExit("REFUSED: invoking user's home directory is not safely owned")
    for index, component in enumerate((".local", "state", "little-mester", "v3-smoke")):
        try:
            os.mkdir(component, 0o700, dir_fd=fd)
        except FileExistsError:
            pass
        try:
            next_fd = os.open(component, flags, dir_fd=fd)
        except OSError as error:
            raise SystemExit("REFUSED: private runtime state path contains a symlink or non-directory") from error
        child = os.fstat(next_fd)
        if not stat.S_ISDIR(child.st_mode) or child.st_uid != uid or child.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            os.close(next_fd)
            raise SystemExit("REFUSED: private runtime state path contains an unsafe directory")
        if index >= 1:
            os.fchmod(next_fd, 0o700)
        os.close(fd)
        fd = next_fd
finally:
    os.close(fd)
print(home / ".local/state/little-mester/v3-smoke")
PY
}

vm_host_create_run_dir() {
  local state_root="$1" stamp run_dir run_id attempt suffix
  stamp="$(date -u +%Y%m%dT%H%M%SZ)" || return 1
  [[ "$stamp" =~ ^[0-9]{8}T[0-9]{6}Z$ ]] || return 1
  for attempt in {1..8}; do
    suffix="$(python3 -I -c 'import secrets; print(secrets.token_hex(16))')" || return 1
    [[ "$suffix" =~ ^[0-9a-f]{32}$ ]] || return 1
    run_id="$stamp-$suffix"
    run_dir="$state_root/$run_id"
    if (umask 077; mkdir -- "$run_dir") 2>/dev/null; then
      chmod 0700 "$run_dir" || return 1
      printf '%s\n' "$run_dir"
      return 0
    fi
    [[ -e "$run_dir" || -L "$run_dir" ]] || return 1
  done
  return 1
}

vm_host_check_run_capacity() {
  python3 -I - "$1" "$VM_HOST_MAX_RETAINED_RUNS" <<'PY'
import os, pathlib, stat, sys
root = pathlib.Path(sys.argv[1])
maximum = int(sys.argv[2])
entries = list(os.scandir(root))
if len(entries) >= maximum:
    print(f"REFUSED: {maximum} diagnostic runs are retained; owner review/cleanup is required", file=sys.stderr)
    raise SystemExit(1)
for item in entries:
    info = item.stat(follow_symlinks=False)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_ISLNK(info.st_mode):
        print("REFUSED: unexpected entry in private run state; preserving it for owner review", file=sys.stderr)
        raise SystemExit(1)
    if (pathlib.Path(item.path) / "disk.qcow2").exists() or (pathlib.Path(item.path) / "ubuntu.img.part").exists():
        print("REFUSED: prior VM state was retained after ambiguous cleanup; owner review is required", file=sys.stderr)
        raise SystemExit(1)
PY
}

vm_host_workspace_capacity_allowed() {
  local mount_root="${1:-}" total_bytes="${2:-}"
  [[ "$mount_root" == yes && "$total_bytes" =~ ^[1-9][0-9]*$ ]] || {
    vm_host_error 'workspace must be the root of a dedicated owner-provisioned bounded filesystem'
    return 1
  }
  (( total_bytes <= VM_HOST_WORKSPACE_MAX_BYTES )) || {
    vm_host_error 'workspace filesystem exceeds the 8-GiB smoke limit'
    return 1
  }
}

vm_host_check_workspace_filesystem() {
  local workspace="$1" facts mount_root total_bytes
  facts="$(python3 -I - "$workspace" <<'PY'
import os, pathlib, sys
path = pathlib.Path(sys.argv[1]).resolve(strict=True)
if not path.is_dir():
    print("REFUSED: selected workspace is not a directory", file=sys.stderr)
    raise SystemExit(1)
usage = os.statvfs(path)
total_bytes = usage.f_blocks * usage.f_frsize
print(("yes" if os.path.ismount(path) else "no"), total_bytes)
PY
)" || return 1
  read -r mount_root total_bytes <<<"$facts"
  vm_host_workspace_capacity_allowed "$mount_root" "$total_bytes"
}

vm_host_resolve_virtiofsd() {
  local path_executable candidate found_candidate=0
  local -a candidates=()
  VM_HOST_VIRTIOFSD_EXECUTABLE=''

  path_executable="$(PATH="$VM_HOST_TRUSTED_PATH" builtin command -v virtiofsd 2>/dev/null || true)"
  if [[ -n "$path_executable" ]]; then
    candidates+=("$path_executable")
  fi
  candidates+=("${VM_HOST_VIRTIOFSD_PATHS[@]}")

  for candidate in "${candidates[@]}"; do
    [[ -e "$candidate" || -L "$candidate" ]] || continue
    found_candidate=1
    [[ "$candidate" == /* ]] || continue
    if python3 -I "$VM_HOST_SCRIPT_ROOT/lib/vm/executable-policy.py" "$candidate" >/dev/null 2>&1; then
      VM_HOST_VIRTIOFSD_EXECUTABLE="$candidate"
      return 0
    fi
  done

  if (( found_candidate )); then
    vm_host_error 'virtiofsd executable is not from a protected root-owned path'
  else
    vm_host_error 'required host command missing: virtiofsd (host installation is never performed automatically)'
  fi
  return 1
}

vm_host_require_workspace_commands() {
  local command executable
  for command in python3 systemctl; do
    executable="$(command -v "$command" 2>/dev/null || true)"
    [[ -n "$executable" ]] || {
      vm_host_error "required workspace host command missing: $command (host installation is never performed automatically)"
      return 1
    }
    python3 -I "$VM_HOST_SCRIPT_ROOT/lib/vm/executable-policy.py" "$executable" >/dev/null || {
      vm_host_error "workspace host command is not from a protected root-owned path: $command"
      return 1
    }
  done
  systemctl show --property=Version --value >/dev/null 2>&1 || {
    vm_host_error 'systemd system manager is unavailable for workspace services'
    return 1
  }
  vm_host_resolve_virtiofsd || return 1
}

vm_host_require_commands() {
  local command
  for command in qemu-system-x86_64 qemu-img curl cat mv ssh ssh-keygen ssh-keyscan socat python3 timeout sha256sum date mktemp mkdir chmod stat id grep rm sleep readlink; do
    local executable
    executable="$(command -v "$command" 2>/dev/null || true)"
    [[ -n "$executable" ]] || {
      vm_host_error "required host command missing: $command (host installation is never performed automatically)"
      return 1
    }
    python3 -I "$VM_HOST_SCRIPT_ROOT/lib/vm/executable-policy.py" "$executable" >/dev/null || {
      vm_host_error "host command is not from a protected root-owned path: $command"
      return 1
    }
  done
  local iso_tool
  iso_tool="$(command -v genisoimage 2>/dev/null || command -v mkisofs 2>/dev/null || true)"
  [[ -n "$iso_tool" ]] || {
    vm_host_error 'required host command missing: genisoimage or mkisofs (host installation is never performed automatically)'
    return 1
  }
  python3 -I "$VM_HOST_SCRIPT_ROOT/lib/vm/executable-policy.py" "$iso_tool" >/dev/null || {
    vm_host_error 'ISO creation command is not from a protected root-owned path'
    return 1
  }
  vm_host_resolve_virtiofsd || return 1
}

vm_host_preflight() {
  local selected_workspace="" workspace_services_only=0 arg home state_root workspace
  while (($#)); do
    arg="$1"; shift
    case "$arg" in
      --workspace-services-only)
        (( workspace_services_only == 0 )) || { vm_host_error '--workspace-services-only may appear only once'; return 2; }
        workspace_services_only=1 ;;
      --workspace)
        (($#)) || { vm_host_error '--workspace requires a value'; return 2; }
        [[ -z "$selected_workspace" ]] || { vm_host_error '--workspace may appear only once'; return 2; }
        selected_workspace="$1"; shift ;;
      *) vm_host_error "unsupported preflight argument: $arg"; return 2 ;;
    esac
  done
  if (( workspace_services_only )); then
    vm_host_require_workspace_commands || return 1
  else
    vm_host_require_kvm || return 1
    vm_host_require_commands || return 1
  fi
  if [[ -n "$selected_workspace" ]]; then
    home="$(vm_host_account_home)" || { vm_host_error 'could not resolve invoking account home'; return 1; }
    state_root="$home/.local/state/little-mester/v3-smoke"
    workspace="$(vm_host_validate_workspace "$selected_workspace" "$VM_HOST_SCRIPT_ROOT" "$state_root")" || return 1
    vm_host_check_workspace_filesystem "$workspace" || return 1
  fi
  if (( workspace_services_only )); then
    printf 'HOST_WORKSPACE_SERVICES_PREFLIGHT_PASS\n'
  else
    printf 'HOST_PREFLIGHT_PASS\n'
  fi
}

vm_host_is_under() {
  python3 -I - "$1" "$2" <<'PY'
import os, pathlib, sys
try:
    candidate = pathlib.Path(sys.argv[1]).resolve(strict=False)
    root = pathlib.Path(sys.argv[2]).resolve(strict=False)
    candidate.relative_to(root)
    raise SystemExit(0)
except ValueError:
    raise SystemExit(1)
except OSError as error:
    print("REFUSED: could not safely compare install and workspace paths", file=sys.stderr)
    raise SystemExit(2) from error
PY
}

vm_host_record_process_identity() {
  local identity_file="$1" pid="$2" executable="$3" expected_arg="$4"
  python3 -I - "$identity_file" "$pid" "$executable" "$expected_arg" <<'PY'
import json, os, pathlib, stat, sys

out, raw_pid, expected_exe, expected_arg = sys.argv[1:]
try:
    pid = int(raw_pid)
    if pid <= 1:
        raise ValueError()
    proc = pathlib.Path(f"/proc/{pid}")
    actual_exe = os.path.realpath(proc / "exe")
    argv = [os.fsdecode(arg) for arg in (proc / "cmdline").read_bytes().split(b"\0") if arg]
    stat_fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    start_time = stat_fields[19]  # Linux /proc stat field 22 (starttime).
    uid_fields = next((line.split() for line in (proc / "status").read_text().splitlines()
                       if line.startswith("Uid:")), [])
    if len(uid_fields) < 2:
        raise ValueError("missing Uid field")
    process_uid = int(uid_fields[1])
    host_boot_id = pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()
except (OSError, ValueError, IndexError, StopIteration):
    raise SystemExit("REFUSED: could not capture child process identity")
expected_exe = os.path.realpath(expected_exe)
if actual_exe != expected_exe or expected_arg not in argv:
    raise SystemExit("REFUSED: spawned process executable/argv did not match the requested run")
record = {"schema": 1, "pid": pid, "uid": process_uid, "host_boot_id": host_boot_id,
          "start_time": start_time, "exe": actual_exe, "argv": argv}
fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as stream:
    json.dump(record, stream, separators=(",", ":"))
    stream.write("\n")
PY
}

vm_host_process_identity_status() {
  local identity_file="$1"
  python3 -I - "$identity_file" <<'PY'
import json, os, pathlib, sys
try:
    record = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
except (OSError, ValueError, TypeError, json.JSONDecodeError):
    raise SystemExit(2)  # Missing or malformed identity is ambiguous.
try:
    host_boot_id = pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()
except OSError:
    raise SystemExit(2)  # Without the current boot ID, identity is ambiguous.
try:
    pid = record["pid"]
    if not isinstance(pid, int) or pid <= 1:
        raise ValueError()
    proc = pathlib.Path(f"/proc/{pid}")
    actual_exe = os.path.realpath(proc / "exe")
    argv = [os.fsdecode(arg) for arg in (proc / "cmdline").read_bytes().split(b"\0") if arg]
    stat_fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    uid_fields = next((line.split() for line in (proc / "status").read_text().splitlines()
                       if line.startswith("Uid:")), [])
    if len(uid_fields) < 2:
        raise ValueError("missing Uid field")
    process_uid = int(uid_fields[1])
    start_time = stat_fields[19]
except FileNotFoundError:
    try:
        proc.stat()
    except FileNotFoundError:
        raise SystemExit(1)  # Process is gone; no signal may be sent.
    except OSError:
        raise SystemExit(2)
    raise SystemExit(2)  # A proc entry exists but identity data is missing.
except (OSError, ValueError, KeyError, TypeError, IndexError, StopIteration):
    raise SystemExit(2)  # Malformed or unreadable identity is ambiguous.
if (type(record.get("schema")) is not int or record.get("schema") != 1
        or type(record.get("uid")) is not int or record.get("host_boot_id") != host_boot_id
        or record.get("uid") != process_uid or str(record.get("start_time")) != start_time
        or record.get("exe") != actual_exe
        or record.get("argv") != argv):
    raise SystemExit(2)
raise SystemExit(0)
PY
}

vm_host_stop_process_identity() {
  local identity_file="$1" absolute_deadline_ms="${2:-}"
  python3 -I - "$identity_file" "$VM_HOST_PROCESS_STOP_GRACE_MS" "$VM_HOST_PROCESS_KILL_SETTLE_MS" "$absolute_deadline_ms" <<'PY'
import json, os, pathlib, select, signal, sys, time

identity_path = pathlib.Path(sys.argv[1])
absolute_deadline_ms = None
try:
    term_grace_ms = int(sys.argv[2])
    kill_settle_ms = int(sys.argv[3])
    if sys.argv[4]:
        absolute_deadline_ms = int(sys.argv[4])
        if absolute_deadline_ms <= 0:
            raise ValueError()
    if (term_grace_ms <= 0 or kill_settle_ms <= 0
            or term_grace_ms + kill_settle_ms > 15000):
        raise ValueError()
except ValueError:
    raise SystemExit("REFUSED: invalid bounded process cleanup deadline")
try:
    record = json.loads(identity_path.read_text(encoding="utf-8"))
    pid = record["pid"]
    if not isinstance(pid, int) or pid <= 1:
        raise ValueError()
    pidfd = os.pidfd_open(pid, 0)
except ProcessLookupError:
    raise SystemExit(0)
except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
    print("REFUSED: process identity is ambiguous; retaining run state", file=sys.stderr)
    raise SystemExit(2)

def matches():
    try:
        proc = pathlib.Path(f"/proc/{pid}")
        exe = os.path.realpath(proc / "exe")
        argv = [os.fsdecode(arg) for arg in (proc / "cmdline").read_bytes().split(b"\0") if arg]
        fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
        uid_fields = next((line.split() for line in (proc / "status").read_text().splitlines()
                           if line.startswith("Uid:")), [])
        if len(uid_fields) < 2:
            return False
        process_uid = int(uid_fields[1])
        host_boot_id = pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        start_time = fields[19]
    except (OSError, ValueError, IndexError, StopIteration):
        return False
    return (type(record.get("schema")) is int and record.get("schema") == 1
            and type(record.get("uid")) is int and record.get("host_boot_id") == host_boot_id
            and record.get("uid") == process_uid and str(record.get("start_time")) == start_time
            and record.get("exe") == exe and record.get("argv") == argv)

try:
    poller = select.poll()
    poller.register(pidfd, select.POLLIN)
    if poller.poll(0):
        raise SystemExit(0)
    if not matches():
        if poller.poll(0):
            raise SystemExit(0)
        print("REFUSED: process identity changed; retaining run state", file=sys.stderr)
        raise SystemExit(2)
    if absolute_deadline_ms is not None:
        remaining_ms = absolute_deadline_ms - time.monotonic_ns() // 1_000_000
        if remaining_ms < 2:
            raise SystemExit("REFUSED: bounded process cleanup deadline expired")
        term_grace_ms = max(1, remaining_ms * 4 // 5)
        kill_settle_ms = remaining_ms - term_grace_ms
        if kill_settle_ms <= 0:
            raise SystemExit("REFUSED: bounded process cleanup deadline expired")
    try:
        signal.pidfd_send_signal(pidfd, signal.SIGTERM)
    except ProcessLookupError:
        pass
    if not poller.poll(term_grace_ms):
        if not matches():
            if poller.poll(0):
                raise SystemExit(0)
            print("REFUSED: process identity changed before escalation; retaining run state", file=sys.stderr)
            raise SystemExit(2)
        if absolute_deadline_ms is not None:
            kill_settle_ms = absolute_deadline_ms - time.monotonic_ns() // 1_000_000
            if kill_settle_ms <= 0:
                raise SystemExit("REFUSED: bounded process cleanup deadline expired before escalation")
        try:
            signal.pidfd_send_signal(pidfd, signal.SIGKILL)
        except ProcessLookupError:
            pass
        if not poller.poll(kill_settle_ms):
            print("REFUSED: owned process did not exit; retaining run state", file=sys.stderr)
            raise SystemExit(1)
finally:
    os.close(pidfd)
PY
}

vm_host_verify_logger_completion() {
  local identity_file="$1" completion_file="$2"
  python3 -I - "$identity_file" "$completion_file" "$VM_HOST_SCRIPT_ROOT/lib/vm/bounded-log.py" <<'PY'
import json, os, pathlib, stat, sys

identity_path, completion_path, expected_helper = map(pathlib.Path, sys.argv[1:])
try:
    record = json.loads(identity_path.read_text(encoding="utf-8"))
    completion_info = os.lstat(completion_path)
    if (not stat.S_ISREG(completion_info.st_mode) or completion_info.st_uid != os.getuid()
            or completion_info.st_mode & 0o077):
        raise ValueError()
    proof = json.loads(completion_path.read_text(encoding="utf-8"))
    argv = record["argv"]
    separator = argv.index("--")
    option = argv.index("--completion-file")
    if (option >= separator or option + 1 >= separator
            or pathlib.Path(argv[option + 1]) != completion_path
            or expected_helper not in [pathlib.Path(arg) for arg in argv[:separator]]):
        raise ValueError()
    child_pid = proof["child_pid"]
    if (proof.get("logger_pid") != record["pid"]
            or str(proof.get("logger_start_time")) != str(record["start_time"])
            or proof.get("process_group_clean") is not True
            or not isinstance(child_pid, int) or child_pid <= 1):
        raise ValueError()
except (OSError, ValueError, KeyError, TypeError, IndexError, json.JSONDecodeError):
    raise SystemExit("REFUSED: bounded logger cleanup proof is missing or invalid")

try:
    entries = os.scandir("/proc")
except OSError as error:
    raise SystemExit("REFUSED: could not verify bounded logger process-group cleanup") from error
with entries:
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            fields = pathlib.Path(entry.path, "stat").read_text().rsplit(")", 1)[1].split()
            process_group, session = int(fields[2]), int(fields[3])
        except FileNotFoundError:
            continue
        except (OSError, ValueError, IndexError) as error:
            raise SystemExit("REFUSED: could not verify bounded logger process-group cleanup") from error
        if process_group == child_pid and session == child_pid:
            raise SystemExit("REFUSED: bounded logger process group still has live members")
PY
}

vm_host_cleanup_one() {
  local identity_file="$1" completion_file="${2:-}"
  if [[ ! -e "$identity_file" && ! -L "$identity_file" ]]; then
    if [[ -n "$completion_file" && ( -e "$completion_file" || -L "$completion_file" ) ]]; then
      printf 'WARNING: bounded logger proof has no matching identity; preserving run state %s\n' "$VM_HOST_RUN_DIR" >&2
      return 1
    fi
    return 0
  fi
  [[ -f "$identity_file" && ! -L "$identity_file" ]] || {
    printf 'WARNING: invalid process identity record; preserving run state %s\n' "$VM_HOST_RUN_DIR" >&2
    return 1
  }
  vm_host_stop_process_identity "$identity_file" || {
    printf 'WARNING: process ownership is ambiguous; preserving run state %s\n' "$VM_HOST_RUN_DIR" >&2
    return 1
  }
  if [[ -n "$completion_file" ]]; then
    vm_host_verify_logger_completion "$identity_file" "$completion_file" || {
      printf 'WARNING: bounded logger completion is unverified; preserving run state %s\n' "$VM_HOST_RUN_DIR" >&2
      return 1
    }
  fi
  if [[ -n "$completion_file" ]]; then
    rm -f -- "$identity_file" "$completion_file"
  else
    rm -f -- "$identity_file"
  fi
}

vm_host_verify_browser_auth_proof() {
  local proof_file="$1"
  python3 -I - "$proof_file" <<'PY'
import json, os, pathlib, stat, sys
path = pathlib.Path(sys.argv[1])
try:
    info = os.lstat(path)
    proof = json.loads(path.read_text(encoding="utf-8"))
except (OSError, ValueError, json.JSONDecodeError):
    raise SystemExit("REFUSED: browser-auth cleanup proof is missing or invalid")
if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
        or stat.S_IMODE(info.st_mode) != 0o600
        or set(proof) != {"version", "ssh_stopped", "control_socket_absent", "listener_verified_closed", "cleanup_complete"}
        or proof.get("version") != 1
        or proof.get("ssh_stopped") is not True
        or proof.get("control_socket_absent") is not True
        or proof.get("listener_verified_closed") is not True
        or proof.get("cleanup_complete") is not True):
    raise SystemExit("REFUSED: browser-auth callback or SSH cleanup is unverified")
PY
}

vm_host_auth_listener_closed() {
  local port_file="$1" helper="$(dirname -- "${BASH_SOURCE[0]}")/callback-listener.py"
  python3 -I "$helper" "$port_file"
}

vm_host_cleanup_browser_auth() {
  local run_dir="$1" auth_identity="$1/auth-session.identity"
  local auth_completion="$1/auth-session.complete" auth_proof="$1/auth-session.proof"
  local ssh_identity="$1/auth-ssh.identity" callback_port_file="$1/auth-callback.port" control_socket=""
  local guest_dir="" cleanup_failed=0
  if [[ -e "$auth_identity" || -L "$auth_identity" || -e "$auth_completion" || -L "$auth_completion" ]]; then
    vm_host_cleanup_one "$auth_identity" "$auth_completion" || cleanup_failed=1
    if [[ -e "$auth_proof" || -L "$auth_proof" ]]; then
      vm_host_verify_browser_auth_proof "$auth_proof" || cleanup_failed=1
    else
      printf 'WARNING: browser-auth session proof is absent; preserving run state %s\n' "$run_dir" >&2
      cleanup_failed=1
    fi
  fi
  if [[ -e "$ssh_identity" || -L "$ssh_identity" ]]; then
    vm_host_cleanup_one "$ssh_identity" || cleanup_failed=1
  fi
  if [[ -e "$callback_port_file" || -L "$callback_port_file" ]]; then
    if ! vm_host_auth_listener_closed "$callback_port_file"; then
      cleanup_failed=1
    fi
    if (( cleanup_failed == 0 )); then rm -f -- "$callback_port_file" || cleanup_failed=1; fi
  fi
  if [[ "${VM_HOST_AUTH_STARTED:-0}" == 1 && -e "$run_dir/qemu.identity" ]]; then
    local run_id="${run_dir##*/}"
    if [[ "$run_id" =~ ^[A-Za-z0-9-]{1,80}$ ]]; then
      guest_dir="/tmp/mester-v3-auth-$run_id"
      if ! vm_host_ssh "$run_dir" \
        "if [ -L '$guest_dir' ]; then exit 1; fi; if [ -e '$guest_dir' ]; then rm -rf -- '$guest_dir'; fi; test ! -e '$guest_dir' && test ! -L '$guest_dir'"; then
        printf 'WARNING: temporary guest browser helper cleanup was not verified\n' >&2
        cleanup_failed=1
      fi
    else
      cleanup_failed=1
    fi
  fi
  if (( cleanup_failed != 0 )); then
    printf 'WARNING: browser-auth cleanup incomplete; preserving run state %s\n' "$run_dir" >&2
    return 1
  fi
  if [[ "${VM_HOST_VIRTIOFS_ALLOCATED:-0}" == 1 ]]; then
    control_socket="$(python3 -I "$VM_HOST_SCRIPT_ROOT/lib/vm/virtiofs-socket.py" auth-path "$run_dir")" || {
      printf 'WARNING: browser-auth control socket path could not be verified; preserving run state %s\n' "$run_dir" >&2
      return 1
    }
    if [[ -e "$control_socket" || -L "$control_socket" ]]; then
      printf 'WARNING: browser-auth control socket remains or was substituted; preserving run state %s\n' "$run_dir" >&2
      return 1
    fi
  fi
  rm -f -- "$auth_proof" "$1/auth-session.log" "$1/auth-ssh.log" || return 1
}

vm_host_cleanup() {
  local cleanup_failed="${VM_HOST_UNTRACKED_CHILD:-0}"
  local auth_cleanup_failed=0 qemu_cleanup_failed=0
  if [[ -z "${VM_HOST_RUN_DIR:-}" ]]; then
    if (( cleanup_failed == 0 )) && [[ "${VM_HOST_SMOKE_COMPLETE_PENDING:-0}" != 1 ]]; then
      return 0
    fi
    printf 'WARNING: cleanup incomplete; run state is unavailable, preserving possible resources\n' >&2
    return 1
  fi
  if ! python3 -I - "$VM_HOST_RUN_DIR" <<'PY'
import os, pathlib, stat, sys

raw = sys.argv[1]
try:
    path = pathlib.Path(raw)
    lexical = pathlib.Path(os.path.abspath(raw))
    resolved = path.resolve(strict=True)
    info = os.lstat(raw)
except (OSError, RuntimeError):
    raise SystemExit("REFUSED: private run-state directory cannot be verified")
if (lexical != resolved or not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid() or info.st_mode & 0o077):
    raise SystemExit("REFUSED: private run-state directory cannot be verified")
PY
  then
    printf 'WARNING: cleanup incomplete; private run state is missing, substituted, or not owner-private; preserving it\n' >&2
    return 1
  fi
  if (( cleanup_failed == 0 )) && ! vm_host_cleanup_browser_auth "$VM_HOST_RUN_DIR"; then
    cleanup_failed=1
    auth_cleanup_failed=1
  fi
  # Auth cleanup failure remains fatal, but it must not strand separately
  # recorded VM helpers. Stop QEMU first; only stop its dependencies if that
  # exact bounded cleanup (including logger proof) succeeded. Once QEMU is
  # gone, a virtiofsd cleanup failure does not prevent stopping the independent
  # proxy process. Any uncertainty retains the run state and suppresses success.
  if (( cleanup_failed == 0 || auth_cleanup_failed == 1 )); then
    if ! vm_host_cleanup_one "$VM_HOST_RUN_DIR/qemu.identity" "$VM_HOST_RUN_DIR/qemu.complete"; then
      cleanup_failed=1
      qemu_cleanup_failed=1
    fi
  fi
  if (( qemu_cleanup_failed == 0 && (cleanup_failed == 0 || auth_cleanup_failed == 1) )); then
    vm_host_cleanup_one "$VM_HOST_RUN_DIR/virtiofsd.identity" "$VM_HOST_RUN_DIR/virtiofsd.complete" || cleanup_failed=1
    vm_host_cleanup_one "$VM_HOST_RUN_DIR/proxy.identity" "$VM_HOST_RUN_DIR/proxy.complete" || cleanup_failed=1
  fi
  if (( qemu_cleanup_failed == 0 )) && [[ "${VM_HOST_VIRTIOFS_ALLOCATED:-0}" == 1 ]] \
    && ! vm_host_validate_virtiofs_artifacts "$VM_HOST_RUN_DIR" stopped; then
    printf 'WARNING: virtiofs socket/PID state is ambiguous; preserving run state %s\n' "$VM_HOST_RUN_DIR" >&2
    cleanup_failed=1
  fi
  if (( cleanup_failed == 0 )); then
    # Retain the run-scoped virtiofs socket pathname and its PID file as
    # post-mortem artifacts. The atomic fresh run directory is never reused;
    # the PID file is validated as data only and is never process authority.
    rm -f -- "$VM_HOST_RUN_DIR/disk.qcow2" "$VM_HOST_RUN_DIR/ubuntu.img.part" \
      "$VM_HOST_RUN_DIR/seed.iso" "$VM_HOST_RUN_DIR/user-data" "$VM_HOST_RUN_DIR/meta-data" \
      "$VM_HOST_RUN_DIR/id_vm_control" "$VM_HOST_RUN_DIR/id_vm_control.pub" \
      "$VM_HOST_RUN_DIR/known_hosts" "$VM_HOST_RUN_DIR/known_hosts.tmp" "$VM_HOST_RUN_DIR/known_hosts.valid" \
      "$VM_HOST_RUN_DIR/qemu.command" "$VM_HOST_RUN_DIR/qemu.debug-stop" \
      "$VM_HOST_RUN_DIR/proxy.port" "$VM_HOST_RUN_DIR/ssh_port" \
      "$VM_HOST_RUN_DIR/model-response.raw" "$VM_HOST_RUN_DIR/docker-container.raw" \
      "$VM_HOST_RUN_DIR/docker-inspect.raw" "$VM_HOST_RUN_DIR/docker-security.raw" \
      "$VM_HOST_RUN_DIR/auth-ssh.identity" "$VM_HOST_RUN_DIR/auth-callback.port" \
      "$VM_HOST_RUN_DIR/auth-session.proof" "$VM_HOST_RUN_DIR/auth-session.log" \
      "$VM_HOST_RUN_DIR/auth-ssh.log" || cleanup_failed=1
  fi
  if (( cleanup_failed == 0 )); then
    python3 -I - "$VM_HOST_RUN_DIR" "$VM_HOST_LOG_LIMIT_BYTES" <<'PY' || cleanup_failed=1
import os, pathlib, sys
root = pathlib.Path(sys.argv[1])
limit = int(sys.argv[2])
for name in ("qemu.log", "virtiofsd.log", "proxy.log", "auth-session.log", "auth-ssh.log"):
    path = root / name
    if not path.is_file() or path.is_symlink():
        continue
    data = path.read_bytes()
    if len(data) > limit:
        temporary = root / (name + ".bounded")
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data[-limit:])
        os.replace(temporary, path)
    os.chmod(path, 0o600, follow_symlinks=False)
PY
  fi
  if (( cleanup_failed != 0 )); then
    printf 'WARNING: cleanup incomplete; private run state retained at %s\n' "$VM_HOST_RUN_DIR" >&2
    return 1
  fi
  return 0
}

vm_host_exit_cleanup() {
  local original_status=$?
  trap - EXIT
  if vm_host_cleanup; then
    if (( original_status == 0 )) && [[ "${VM_HOST_SMOKE_COMPLETE_PENDING:-0}" == 1 ]]; then
      printf 'Smoke acceptance stages completed.\n' || exit 1
    fi
    exit "$original_status"
  fi
  if (( original_status == 0 )); then
    exit 1
  fi
  exit "$original_status"
}

vm_host_ssh() {
  local run_dir="$1" command="$2" limit="${3:-$VM_HOST_CONTROL_TIMEOUT}"
  vm_host_ssh_bounded "$run_dir" - "$command" "$limit" 0 0
}

vm_host_ssh_capture() {
  local run_dir="$1" output="$2" command="$3" limit="${4:-$VM_HOST_CONTROL_TIMEOUT}"
  vm_host_ssh_bounded "$run_dir" "$output" "$command" "$limit" 0 0
}

# Interactive owner SSH is deliberately separate from the bounded control
# channel above: it has no wall-clock deadline and does not own the VM
# lifecycle. Disconnecting this client must never stop the parent session.
vm_host_ssh_interactive() {
  local run_dir="$1" ssh_port
  if ! python3 -I - "$run_dir" <<'PY'
import os, pathlib, stat, sys
raw = pathlib.Path(sys.argv[1])
try:
    info = os.lstat(raw)
    resolved = raw.resolve(strict=True)
except (OSError, RuntimeError):
    raise SystemExit(1)
if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
        or info.st_mode & 0o077 or raw.absolute() != resolved):
    raise SystemExit(1)
for name in ("id_vm_control", "known_hosts", "ssh_port"):
    try:
        item = os.lstat(raw / name)
    except OSError:
        raise SystemExit(1)
    if (not stat.S_ISREG(item.st_mode) or item.st_uid != os.getuid()
            or stat.S_IMODE(item.st_mode) != 0o600):
        raise SystemExit(1)
PY
  then
    vm_host_error 'interactive SSH run state is unavailable, substituted, or not private'
    return 2
  fi
  ssh_port="$(<"$run_dir/ssh_port")" || {
    vm_host_error 'interactive SSH port is unavailable'
    return 2
  }
  [[ "$ssh_port" =~ ^[0-9]{1,5}$ ]] && (( ssh_port >= 1024 && ssh_port <= 65535 )) || {
    vm_host_error 'interactive SSH port is invalid'
    return 2
  }
  [[ -f "$run_dir/id_vm_control" && ! -L "$run_dir/id_vm_control" \
    && -f "$run_dir/known_hosts" && ! -L "$run_dir/known_hosts" ]] || {
    vm_host_error 'interactive SSH identity or host-key file is unavailable'
    return 2
  }
  exec ssh -F /dev/null -tt \
    -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$run_dir/known_hosts" -o GlobalKnownHostsFile=/dev/null \
    -o IdentitiesOnly=yes -o IdentityAgent=none -o ProxyCommand=none -o ProxyJump=none \
    -o CanonicalizeHostname=no -o ControlMaster=no -o ControlPath=none \
    -o ClearAllForwardings=yes -o ForwardAgent=no -o ForwardX11=no \
    -o PermitLocalCommand=no -o EscapeChar=none -o LogLevel=ERROR \
    -i "$run_dir/id_vm_control" -p "$ssh_port" "mester@127.0.0.1"
}

vm_host_ssh_bounded() {
  local run_dir="$1" output="$2" command="$3" limit="$4"
  local inherit_stdin="${5:-0}" force_tty="${6:-0}"
  local bounded_logger="$VM_HOST_SCRIPT_ROOT/lib/vm/bounded-log.py"
  local -a logger_options=(--fail-on-overflow)
  local -a ssh_options=(-F /dev/null)
  local ssh_port
  [[ "$limit" =~ ^[1-9][0-9]*$ ]] || { vm_host_error 'SSH command deadline must be a positive integer'; return 2; }
  ssh_port="$(<"$run_dir/ssh_port")"
  [[ "$ssh_port" =~ ^[0-9]{1,5}$ ]] || { vm_host_error 'SSH control port is invalid'; return 2; }
  if (( inherit_stdin )); then logger_options+=(--stdin); fi
  if (( force_tty )); then ssh_options+=(-tt); else ssh_options+=(-T); fi
  ssh_options+=(
    -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes
    -o UserKnownHostsFile="$run_dir/known_hosts" -o GlobalKnownHostsFile=/dev/null
    -o IdentitiesOnly=yes -o IdentityAgent=none -o ProxyCommand=none -o ProxyJump=none
    -o CanonicalizeHostname=no -o ControlMaster=no -o ClearAllForwardings=yes
    -o PermitLocalCommand=no -o LogLevel=ERROR
    -i "$run_dir/id_vm_control" -p "$ssh_port" "mester@127.0.0.1" "$command"
  )
  python3 -I "$bounded_logger" "$output" "$VM_HOST_GUEST_OUTPUT_LIMIT_BYTES" \
    "${logger_options[@]}" -- timeout --signal=TERM --kill-after=5 "$limit" ssh "${ssh_options[@]}"
}

vm_host_write_cloud_seed() {
  local run_dir="$1" vm_name="$2" uid="$3" pubkey="$4" iso_tool
  if ! vm_host_cloud_init "$vm_name" "$uid" "$pubkey" >"$run_dir/user-data"; then
    vm_host_error 'cloud-init seed generation failed'
    return 1
  fi
  if ! printf 'instance-id: %s\nlocal-hostname: %s\n' "$vm_name" "$vm_name" >"$run_dir/meta-data"; then
    vm_host_error 'cloud-init metadata creation failed'
    return 1
  fi
  chmod 0600 "$run_dir/user-data" "$run_dir/meta-data" || return 1
  if command -v genisoimage >/dev/null 2>&1; then iso_tool=genisoimage; else iso_tool=mkisofs; fi
  if ! "$iso_tool" -quiet -rock -joliet -output "$run_dir/seed.iso" -V cidata "$run_dir/user-data" "$run_dir/meta-data"; then
    vm_host_error 'cloud-init seed image creation failed'
    return 1
  fi
  chmod 0600 "$run_dir/seed.iso" || return 1
}

vm_host_prepare_disk() {
  local run_dir="$1" download="$1/ubuntu.img.part"
  printf 'stage: pinned Ubuntu base download\n'
  if ! curl -q --fail --location --silent --show-error --max-time "$VM_HOST_DOWNLOAD_TIMEOUT" \
    --retry 2 --output "$download" "$VM_HOST_IMAGE_URL"; then
    vm_host_error 'pinned Ubuntu image download failed'
    return 1
  fi
  printf '%s  %s\n' "$VM_HOST_IMAGE_SHA256" "$download" | sha256sum --check --status || {
    vm_host_error 'pinned Ubuntu image checksum mismatch'
    return 1
  }
  if ! qemu-img convert -f qcow2 -O qcow2 "$download" "$run_dir/disk.qcow2"; then
    vm_host_error 'pinned Ubuntu image conversion failed'
    return 1
  fi
  if ! qemu-img resize "$run_dir/disk.qcow2" "${VM_HOST_DISK_GIB}G"; then
    vm_host_error 'VM disk sizing failed'
    return 1
  fi
  rm -f -- "$download" || return 1
}

vm_host_start_proxy() {
  local run_dir="$1" proxy_script="$VM_HOST_SCRIPT_ROOT/lib/vm/proxy.py"
  local bounded_logger="$VM_HOST_SCRIPT_ROOT/lib/vm/bounded-log.py"
  local port_file="$1/proxy.port" completion_file="$1/proxy.complete"
  local pid python_exe status end
  rm -f -- "$port_file" "$completion_file"
  : >"$run_dir/proxy.log" || { vm_host_error 'could not create private proxy log'; return 1; }
  (umask 077; python3 -I "$bounded_logger" "$run_dir/proxy.log" "$VM_HOST_LOG_LIMIT_BYTES" \
    --completion-file "$completion_file" -- \
    python3 -I "$proxy_script" --port-file "$port_file") </dev/null &
  pid="$!"
  VM_HOST_UNTRACKED_CHILD=1
  python_exe="$(readlink -f -- "$(command -v python3)")" || return 1
  vm_host_record_process_identity "$run_dir/proxy.identity" "$pid" "$python_exe" "$bounded_logger" || {
    vm_host_error 'could not bind egress proxy to an exact run-owned process identity'
    return 1
  }
  VM_HOST_UNTRACKED_CHILD=0
  chmod 0600 "$run_dir/proxy.identity" "$run_dir/proxy.log" || return 1
  end=$((SECONDS + 10))
  while (( SECONDS < end )); do
    [[ -s "$port_file" ]] && break
    if vm_host_process_identity_status "$run_dir/proxy.identity"; then
      :
    else
      status=$?
      (( status == 1 )) && break
      vm_host_error 'egress proxy process identity became ambiguous'
      return 1
    fi
    sleep 0.1
  done
  [[ -s "$port_file" ]] || { vm_host_error 'public-only HTTP(S) egress proxy did not become ready'; return 1; }
  VM_HOST_PROXY_PORT="$(<"$port_file")"
  [[ "$VM_HOST_PROXY_PORT" =~ ^[0-9]{1,5}$ ]] && (( VM_HOST_PROXY_PORT >= 1024 && VM_HOST_PROXY_PORT <= 65535 )) || {
    vm_host_error 'egress proxy returned an invalid listener port'
    return 1
  }
}

vm_host_start_virtiofs() {
  local run_dir="$1" workspace="$2" socket auth_socket pid_file
  local completion_file="$1/virtiofsd.complete" pid executable status end
  local socket_helper="$VM_HOST_SCRIPT_ROOT/lib/vm/virtiofs-socket.py"
  local bounded_logger="$VM_HOST_SCRIPT_ROOT/lib/vm/bounded-log.py"
  [[ -n "$VM_HOST_VIRTIOFSD_EXECUTABLE" ]] || { vm_host_error 'virtiofsd has not passed host preflight'; return 1; }
  socket="$(python3 -I "$socket_helper" allocate "$run_dir")" || {
    vm_host_error 'could not securely allocate a short per-run virtiofs socket path'
    return 1
  }
  VM_HOST_VIRTIOFS_ALLOCATED=1
  auth_socket="$(python3 -I "$socket_helper" auth-path "$run_dir")" || {
    vm_host_error 'private browser-auth SSH control socket path is unavailable or too long'
    return 1
  }
  [[ ! -e "$auth_socket" && ! -L "$auth_socket" ]] || {
    vm_host_error 'refusing a pre-existing browser-auth SSH control socket'
    return 1
  }
  pid_file="$socket.pid"
  [[ ! -e "$socket" && ! -L "$socket" && ! -e "$pid_file" && ! -L "$pid_file" ]] || {
    vm_host_error 'refusing pre-existing virtiofs socket or PID path'
    return 1
  }
  python3 -I "$socket_helper" create-log "$run_dir" virtiofsd.log || {
    vm_host_error 'could not exclusively pre-create the private virtiofsd log'
    return 1
  }
  rm -f -- "$completion_file"
  (umask 077; python3 -I "$bounded_logger" "$run_dir/virtiofsd.log" "$VM_HOST_LOG_LIMIT_BYTES" \
    --completion-file "$completion_file" -- \
    "$VM_HOST_VIRTIOFSD_EXECUTABLE" --shared-dir "$workspace" --socket-path "$socket" --rlimit-nofile=1048576) </dev/null &
  pid="$!"
  VM_HOST_UNTRACKED_CHILD=1
  executable="$(readlink -f -- "$(command -v python3)")" || return 1
  vm_host_record_process_identity "$run_dir/virtiofsd.identity" "$pid" "$executable" "$bounded_logger" || {
    vm_host_error 'could not bind virtiofsd to an exact run-owned process identity'
    return 1
  }
  VM_HOST_UNTRACKED_CHILD=0
  chmod 0600 "$run_dir/virtiofsd.identity" || return 1
  end=$((SECONDS + 15))
  while (( SECONDS < end )); do
    if [[ -S "$socket" && -f "$pid_file" ]]; then
      vm_host_validate_virtiofs_artifacts "$run_dir" startup || return 1
      return 0
    fi
    if vm_host_process_identity_status "$run_dir/virtiofsd.identity"; then
      :
    else
      status=$?
      (( status == 1 )) && break
      vm_host_error 'virtiofsd process identity became ambiguous'
      return 1
    fi
    sleep 0.2
  done
  vm_host_error 'virtiofsd did not create its run-owned workspace socket'
  return 1
}

vm_host_validate_virtiofs_artifacts() {
  local operation="${2:-startup}"
  case "$operation" in
    startup) operation=startup ;;
    stopped) operation=stopped ;;
    *) vm_host_error 'invalid virtiofs artifact validation mode'; return 2 ;;
  esac
  python3 -I "$VM_HOST_SCRIPT_ROOT/lib/vm/virtiofs-socket.py" "$operation" "$1"
}

vm_host_free_port() {
  python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

vm_host_start_qemu() {
  local run_dir="$1" vm_name="$2" workspace="$3" ssh_port="$4" pid executable status end qemu_lines
  local socket
  local bounded_logger="$VM_HOST_SCRIPT_ROOT/lib/vm/bounded-log.py"
  local completion_file="$1/qemu.complete"
  local -a debug_option=()
  if (( VM_HOST_DEBUG )); then
    debug_option=(--debug-provisioning-until "$run_dir/qemu.debug-stop")
  fi
  socket="$(python3 -I "$VM_HOST_SCRIPT_ROOT/lib/vm/virtiofs-socket.py" path "$run_dir")" || {
    vm_host_error 'could not verify the allocated short virtiofs socket path for QEMU'
    return 1
  }
  qemu_lines="$(python3 -I "$VM_HOST_SCRIPT_ROOT/lib/vm/parent-qemu.py" --smoke-argv \
    --executable "$(command -v qemu-system-x86_64)" --vm-name "$vm_name" \
    --cpus "$VM_HOST_CPU_COUNT" --memory-mib "$VM_HOST_MEMORY_MIB" \
    --seed "$run_dir/seed.iso" --disk "$run_dir/disk.qcow2" \
    --virtiofs-socket "$socket" --ssh-port "$ssh_port" \
    --proxy-port "$VM_HOST_PROXY_PORT")" || return 1
  local -a qemu=()
  mapfile -t qemu <<<"$qemu_lines"
  (( ${#qemu[@]} > 0 )) || return 1
  printf '%q ' "${qemu[@]}" >"$run_dir/qemu.command" || return 1
  chmod 0600 "$run_dir/qemu.command" || return 1
  : >"$run_dir/qemu.log" || return 1
  chmod 0600 "$run_dir/qemu.log" || return 1
  rm -f -- "$completion_file"
  python3 -I "$bounded_logger" "$run_dir/qemu.log" "$VM_HOST_LOG_LIMIT_BYTES" \
    --completion-file "$completion_file" "${debug_option[@]}" -- \
    "${qemu[@]}" </dev/null &
  pid="$!"
  VM_HOST_UNTRACKED_CHILD=1
  executable="$(readlink -f -- "$(command -v python3)")" || return 1
  vm_host_record_process_identity "$run_dir/qemu.identity" "$pid" "$executable" "$bounded_logger" || {
    vm_host_error 'could not bind QEMU to an exact run-owned process identity'
    return 1
  }
  VM_HOST_UNTRACKED_CHILD=0
  chmod 0600 "$run_dir/qemu.identity" || return 1
  printf '%s\n' "$ssh_port" >"$run_dir/ssh_port" || return 1
  chmod 0600 "$run_dir/ssh_port" || return 1
  end=$((SECONDS + 3))
  while (( SECONDS < end )); do
    if vm_host_process_identity_status "$run_dir/qemu.identity"; then return 0; else status=$?; fi
    (( status == 1 )) && break
    if (( status != 2 )); then break; fi
    sleep 0.1
  done
  vm_host_error 'QEMU exited or changed identity immediately after launch'
  return 1
}

vm_host_wait_ssh() {
  local run_dir="$1" ssh_port="$2" end
  end=$((SECONDS + VM_HOST_BOOT_TIMEOUT))
  while (( SECONDS < end )); do
    if ! vm_host_process_identity_status "$run_dir/qemu.identity"; then
      vm_host_error 'run-owned QEMU exited or its process identity became ambiguous before guest SSH readiness'
      return 1
    fi
    if python3 -I "$VM_HOST_SCRIPT_ROOT/lib/vm/bounded-log.py" \
      "$run_dir/known_hosts.tmp" "$VM_HOST_SSH_KEY_LIMIT_BYTES" --fail-on-overflow -- \
      timeout --signal=TERM --kill-after=2 3 ssh-keyscan -T 2 -t ed25519 -p "$ssh_port" -H 127.0.0.1; then
      if (umask 077; grep -E '^\|1\|[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+[[:space:]]+ssh-ed25519[[:space:]]+[A-Za-z0-9+/=]+$' \
        "$run_dir/known_hosts.tmp" >"$run_dir/known_hosts.valid") && [[ -s "$run_dir/known_hosts.valid" ]]; then
        chmod 0600 "$run_dir/known_hosts.valid"
        mv -- "$run_dir/known_hosts.valid" "$run_dir/known_hosts"
        rm -f -- "$run_dir/known_hosts.tmp"
        return 0
      fi
    fi
    sleep 1 || return 1
  done
  vm_host_error "guest SSH did not become ready within ${VM_HOST_BOOT_TIMEOUT}s"
}

vm_host_cloud_init_status_command() {
  local policy_path="$VM_HOST_SCRIPT_ROOT/lib/vm/cloud-init-status.py"
  /usr/bin/python3 -I - "$policy_path" <<'PY'
import base64
import pathlib
import shlex
import sys

policy = base64.b64encode(pathlib.Path(sys.argv[1]).read_bytes()).decode("ascii")
remote = r'''import base64,os,subprocess,sys
namespace={}
exec(compile(base64.b64decode(sys.argv[1],validate=True),"<cloud-init-status-policy>","exec"),namespace)
argv=sys.argv[2:]
if argv != ["/usr/bin/cloud-init","status","--wait","--format=json"]: raise SystemExit(41)
process=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,close_fds=True)
output=bytearray(); oversized=False
try:
 while True:
  chunk=os.read(process.stdout.fileno(),min(4096,namespace["MAX_STATUS_OUTPUT"]+1-len(output)))
  if not chunk: break
  output.extend(chunk)
  if len(output)>namespace["MAX_STATUS_OUTPUT"]:
   oversized=True; process.kill(); break
 return_code=process.wait()
except (OSError,ValueError,subprocess.SubprocessError):
 oversized=True
 if process.poll() is None: process.kill()
 process.wait()
state=("INCONCLUSIVE" if oversized else namespace["classify_status"](return_code,bytes(output)))
result={"DONE":("CLOUD_INIT_DONE",0),"RUNNING":("CLOUD_INIT_RUNNING",10)}.get(state,("CLOUD_INIT_FAILED",41))
print(result[0]); raise SystemExit(result[1])'''
command = ["/usr/bin/python3", "-I", "-c", remote, policy,
           "/usr/bin/cloud-init", "status", "--wait", "--format=json"]
print(" ".join(shlex.quote(value) for value in command))
PY
}

vm_host_provisioning_ready() {
  local run_dir="$1" security_output="$1/docker-security.raw" security status cloud_init_command
  printf 'stage: waiting for cloud-init and rootless guest readiness\n'
  cloud_init_command="$(vm_host_cloud_init_status_command)" || {
    vm_host_error 'could not prepare the fixed cloud-init status policy'
    return 1
  }
  if vm_host_ssh "$run_dir" "$cloud_init_command" "$VM_HOST_PROVISION_TIMEOUT"; then
    :
  else
    status=$?
    case "$status" in
      124)
        vm_host_error "cloud-init provisioning timed out after ${VM_HOST_PROVISION_TIMEOUT}s; guest may still be provisioning"
        ;;
      255)
        vm_host_error 'SSH transport failed while waiting for cloud-init provisioning'
        ;;
      *)
        vm_host_error "cloud-init reported failure (exit ${status}); guest output suppressed"
        ;;
    esac
    return 1
  fi
  if ! vm_host_ssh "$run_dir" 'test -f /var/lib/mester-v3-provisioned'; then
    vm_host_error 'guest provisioning completion marker is missing'
    return 1
  fi
  if ! vm_host_ssh "$run_dir" 'mountpoint -q /workspace'; then
    vm_host_error 'guest workspace mount is missing'
    return 1
  fi
  if ! vm_host_ssh "$run_dir" 'test ! -S /var/run/docker.sock'; then
    vm_host_error 'rootful Docker socket is present; refusing rootful fallback'
    return 1
  fi
  if vm_host_ssh_capture "$run_dir" "$security_output" \
    'env -i HOME=/home/mester PATH=/usr/local/bin:/usr/bin:/bin XDG_RUNTIME_DIR=/run/user/'"$(id -u)"' DOCKER_HOST=unix:///run/user/'"$(id -u)"'/docker.sock /usr/bin/docker info --format "{{json .SecurityOptions}}"'; then
    :
  else
    status=$?
    rm -f -- "$security_output"
    vm_host_error "guest rootless Docker readiness failed (exit ${status}); output suppressed"
    return 1
  fi
  security="$(<"$security_output")"
  rm -f -- "$security_output"
  [[ "$security" == *rootless* ]] || { vm_host_error 'guest Docker did not report rootless; no rootful fallback'; return 1; }
  printf 'ROOTLESS_DOCKER_OK\n' || return 1
}

vm_host_browser_auth_budget() {
  local remaining="$1" reserve=$((VM_HOST_PROVIDER_TIMEOUT + 2 * VM_HOST_DOCKER_TIMEOUT + 6 * VM_HOST_CONTROL_TIMEOUT))
  [[ "$remaining" =~ ^[0-9]+$ ]] || { vm_host_error 'whole-smoke remaining budget is invalid'; return 1; }
  (( remaining > reserve )) || {
    vm_host_error 'insufficient smoke budget remains for browser authentication, provider, and container stages'
    return 1
  }
  local available=$((remaining - reserve))
  (( available <= VM_HOST_BROWSER_AUTH_TIMEOUT )) || available="$VM_HOST_BROWSER_AUTH_TIMEOUT"
  printf '%s\n' "$available"
}

vm_host_auth_guest_cleanup() {
  local run_dir="$1" run_id="${1##*/}" guest_dir
  [[ "$run_id" =~ ^[A-Za-z0-9-]{1,80}$ ]] || { vm_host_error 'temporary guest browser path is invalid'; return 1; }
  guest_dir="/tmp/mester-v3-auth-$run_id"
  vm_host_ssh "$run_dir" \
    "if [ -L '$guest_dir' ]; then exit 1; fi; if [ -e '$guest_dir' ]; then rm -rf -- '$guest_dir'; fi; test ! -e '$guest_dir' && test ! -L '$guest_dir'"
}

vm_host_browser_auth_session() {
  local run_dir="$1" timeout_seconds="$2" bounded_logger="$VM_HOST_SCRIPT_ROOT/lib/vm/bounded-log.py"
  local auth_script="$VM_HOST_SCRIPT_ROOT/lib/vm/browser-auth-session.py" ssh_exe python_exe ssh_port run_id guest_dir
  local pid status identity_file="$1/auth-session.identity" completion_file="$1/auth-session.complete"
  local proof_file="$1/auth-session.proof" control_socket=""
  local callback_port_file="$1/auth-callback.port" ssh_identity="$1/auth-ssh.identity"
  [[ "$timeout_seconds" =~ ^[1-9][0-9]*$ ]] || { vm_host_error 'browser-auth deadline must be a positive integer'; return 2; }
  ssh_port="$(<"$run_dir/ssh_port")"
  [[ "$ssh_port" =~ ^[0-9]{1,5}$ ]] || { vm_host_error 'SSH control port is invalid'; return 1; }
  run_id="${run_dir##*/}"
  [[ "$run_id" =~ ^[A-Za-z0-9-]{1,80}$ ]] || { vm_host_error 'temporary guest browser path is invalid'; return 1; }
  guest_dir="/tmp/mester-v3-auth-$run_id"
  control_socket="$(python3 -I "$VM_HOST_SCRIPT_ROOT/lib/vm/virtiofs-socket.py" auth-path "$run_dir")" || {
    vm_host_error 'could not verify the private short browser-auth SSH control path'
    return 1
  }
  [[ ! -e "$control_socket" && ! -L "$control_socket" ]] || {
    vm_host_error 'refusing a pre-existing browser-auth SSH control socket'
    return 1
  }
  ssh_exe="$(command -v ssh)" || { vm_host_error 'SSH executable is unavailable'; return 1; }
  python_exe="$(readlink -f -- "$(command -v python3)")" || return 1
  rm -f -- "$identity_file" "$completion_file" "$proof_file" "$callback_port_file" "$ssh_identity"
  printf 'stage: owner ChatGPT browser login (maximum %ss)\n' "$timeout_seconds"
  (
    logger_stdin=()
    if { exec 0<>/dev/tty; } 2>/dev/null; then logger_stdin+=(--stdin); fi
    exec python3 -I "$bounded_logger" - "$VM_HOST_GUEST_OUTPUT_LIMIT_BYTES" \
      --fail-on-overflow "${logger_stdin[@]}" --completion-file "$completion_file" -- \
      python3 -I "$auth_script" \
        --ssh "$ssh_exe" --ssh-port "$ssh_port" \
        --identity-file "$run_dir/id_vm_control" --known-hosts "$run_dir/known_hosts" \
        --control-socket "$control_socket" --ssh-identity "$ssh_identity" \
        --callback-port-file "$callback_port_file" --proof-file "$proof_file" \
        --run-dir "$run_dir" --guest-auth-dir "$guest_dir" \
        --timeout-seconds "$timeout_seconds" --output-limit "$VM_HOST_GUEST_OUTPUT_LIMIT_BYTES"
  ) &
  pid="$!"
  VM_HOST_UNTRACKED_CHILD=1
  vm_host_record_process_identity "$identity_file" "$pid" "$python_exe" "$bounded_logger" || {
    vm_host_error 'could not bind browser-auth session to an exact bounded process identity'
    return 1
  }
  VM_HOST_UNTRACKED_CHILD=0
  if wait "$pid"; then status=0; else status=$?; fi
  if ! vm_host_verify_logger_completion "$identity_file" "$completion_file"; then
    vm_host_error 'browser-auth output or process cleanup proof is invalid'
    return 1
  fi
  if ! vm_host_verify_browser_auth_proof "$proof_file"; then
    vm_host_error 'browser-auth SSH/callback cleanup was not verified'
    return 1
  fi
  if (( status != 0 )); then
    case "$status" in
      124) vm_host_error 'ChatGPT browser authentication exceeded its bounded deadline' ;;
      130) vm_host_error 'ChatGPT browser authentication was cancelled by the owner' ;;
      71) vm_host_error 'AUTH_URL_MISSING: guest produced no authorization output' ;;
      72) vm_host_error 'AUTH_OUTPUT_UNEXPECTED: guest output did not contain an authorization URL' ;;
      73) vm_host_error 'AUTH_URL_INVALID: authorization endpoint or query did not match the pinned protocol' ;;
      74) vm_host_error 'AUTH_CALLBACK_UNSUPPORTED: callback did not match the pinned localhost ports' ;;
      75) vm_host_error 'AUTH_SESSION_FAILURE: browser-auth session could not safely start or continue' ;;
      76) vm_host_error 'desktop portal was unavailable and no usable manual browser fallback existed' ;;
      77) vm_host_error 'callback forwarding or localhost verification failed safely' ;;
      78) vm_host_error 'AUTH_PROCESS_EXIT: guest authentication process exited nonzero' ;;
      79) vm_host_error 'AUTH_URL_CHANGED: a second or changed authorization attempt was refused' ;;
      80) vm_host_error 'AUTH_URL_INCOMPLETE: authorization endpoint text was seen, but no complete URL was extracted' ;;
      *) vm_host_error 'AUTH_PROCESS_EXIT: browser-auth process/session failed; OAuth details were intentionally suppressed' ;;
    esac
    return 1
  fi
}

vm_host_browser_auth_smoke() {
  local run_dir="$1" model="$2" timeout_seconds="$3" run_id guest_dir
  vm_host_validate_model "$model" || return 1
  if (( VM_HOST_DEBUG )); then
    : >"$run_dir/qemu.debug-stop" || { vm_host_error 'could not stop guest provisioning debug output before authentication'; return 1; }
    chmod 0600 "$run_dir/qemu.debug-stop" || return 1
  fi
  run_id="${run_dir##*/}"
  [[ "$run_id" =~ ^[A-Za-z0-9-]{1,80}$ ]] || { vm_host_error 'temporary guest browser path is invalid'; return 1; }
  guest_dir="/tmp/mester-v3-auth-$run_id"
  VM_HOST_AUTH_STARTED=1
  if ! vm_host_ssh "$run_dir" \
    "test ! -e '$guest_dir' && test ! -L '$guest_dir' && umask 077 && mkdir -m 700 -- '$guest_dir'"; then
    vm_host_error 'could not create a fresh private guest browser-path directory'
    return 1
  fi
  if ! vm_host_ssh "$run_dir" \
    "test -x /usr/bin/node && test ! -e '$guest_dir/node' && ln -s -- /usr/bin/node '$guest_dir/node' && test -L '$guest_dir/node' && test ! -e '$guest_dir/xdg-open' && test ! -e '$guest_dir/gio'"; then
    vm_host_error 'could not prepare the temporary guest Node path without a browser opener'
    return 1
  fi
  vm_host_browser_auth_session "$run_dir" "$timeout_seconds" || return 1
  if ! vm_host_auth_listener_closed "$run_dir/auth-callback.port"; then
    vm_host_error 'temporary host callback listener was not closed before model acceptance'
    return 1
  fi
  rm -f -- "$run_dir/auth-callback.port" || return 1
  if ! vm_host_ssh "$run_dir" \
    'test -d /home/mester/.local/share/opencode && test ! -L /home/mester/.local/share/opencode && test "$(stat -c %u:%g:%a /home/mester/.local/share/opencode)" = "$(id -u):$(id -g):700" && test -f /home/mester/.local/share/opencode/opencode.db && test ! -L /home/mester/.local/share/opencode/opencode.db && chmod 0600 /home/mester/.local/share/opencode/opencode.db && test "$(stat -c %u:%g:%a /home/mester/.local/share/opencode/opencode.db)" = "$(id -u):$(id -g):600"'; then
    vm_host_error 'guest OpenCode auth database is not private mode 0600'
    return 1
  fi
  if ! vm_host_auth_guest_cleanup "$run_dir"; then
    vm_host_error 'temporary guest browser-path cleanup was not verified'
    return 1
  fi
  VM_HOST_AUTH_STARTED=0
  printf 'BROWSER_AUTH_OK\n'
}

vm_host_model_smoke() {
  local run_dir="$1" model="$2" response="$1/model-response.raw" rc
  printf 'stage: requesting real OpenCode model response\n'
  if vm_host_ssh_capture "$run_dir" "$response" \
    "env -i HOME=/home/mester PATH=/usr/local/bin:/usr/bin:/bin XDG_DATA_HOME=/home/mester/.local/share XDG_CONFIG_HOME=/home/mester/.config HTTP_PROXY=http://10.0.2.100:3128 HTTPS_PROXY=http://10.0.2.100:3128 opencode run --model '$model' 'Reply with exactly: VM_RESPONSE_OK'" \
    "$VM_HOST_PROVIDER_TIMEOUT"; then
    rc=0
  else
    rc=$?
  fi
  if (( rc != 0 )) || ! grep -Fxq 'VM_RESPONSE_OK' "$response"; then
    rm -f -- "$response"
    vm_host_error 'OpenCode did not produce the required real response marker; details suppressed'
    return 1
  fi
  rm -f -- "$response"
  printf 'VM_RESPONSE_OK\n' || return 1
}

vm_host_docker_smoke() {
  local run_dir="$1" output="$1/docker-container.raw" inspect_output="$1/docker-inspect.raw" digest
  printf 'stage: executing rootless guest Docker container\n'
  if ! vm_host_ssh_capture "$run_dir" "$inspect_output" \
    "env -i HOME=/home/mester PATH=/usr/local/bin:/usr/bin:/bin XDG_RUNTIME_DIR=/run/user/$(id -u) DOCKER_HOST=unix:///run/user/$(id -u)/docker.sock /usr/bin/docker image inspect --format '{{index .RepoDigests 0}}' '$VM_HOST_DOCKER_IMAGE' 2>/dev/null || true"; then
    rm -f -- "$inspect_output"
    vm_host_error 'could not inspect the rootless Docker image cache'
    return 1
  fi
  digest="$(<"$inspect_output")"
  rm -f -- "$inspect_output"
  if [[ -z "$digest" ]]; then
    vm_host_ssh "$run_dir" \
      "env -i HOME=/home/mester PATH=/usr/local/bin:/usr/bin:/bin XDG_RUNTIME_DIR=/run/user/$(id -u) DOCKER_HOST=unix:///run/user/$(id -u)/docker.sock HTTP_PROXY=http://10.0.2.100:3128 HTTPS_PROXY=http://10.0.2.100:3128 /usr/bin/docker pull '$VM_HOST_DOCKER_IMAGE'" \
      "$VM_HOST_DOCKER_TIMEOUT" >/dev/null 2>&1 || {
      vm_host_error 'rootless Docker image pull failed; output suppressed'
      return 1
    }
    if ! vm_host_ssh_capture "$run_dir" "$inspect_output" \
      "env -i HOME=/home/mester PATH=/usr/local/bin:/usr/bin:/bin XDG_RUNTIME_DIR=/run/user/$(id -u) DOCKER_HOST=unix:///run/user/$(id -u)/docker.sock /usr/bin/docker image inspect --format '{{index .RepoDigests 0}}' '$VM_HOST_DOCKER_IMAGE'"; then
      rm -f -- "$inspect_output"
      vm_host_error 'could not read the rootless Docker image digest'
      return 1
    fi
    digest="$(<"$inspect_output")"
    rm -f -- "$inspect_output"
  fi
  [[ "$digest" == *@sha256:* ]] || { vm_host_error 'Docker image has no immutable RepoDigest'; return 1; }
  printf 'Docker image identity: %s\n' "$digest"
  if ! vm_host_ssh_capture "$run_dir" "$output" \
    "env -i HOME=/home/mester PATH=/usr/local/bin:/usr/bin:/bin XDG_RUNTIME_DIR=/run/user/$(id -u) DOCKER_HOST=unix:///run/user/$(id -u)/docker.sock /usr/bin/docker run --rm '$digest' sh -c 'printf DOCKER_CONTAINER_OK'" \
    "$VM_HOST_DOCKER_TIMEOUT"; then
    rm -f -- "$output"
    vm_host_error 'guest container execution failed; output suppressed'
    return 1
  fi
  if ! grep -Fxq 'DOCKER_CONTAINER_OK' "$output"; then
    rm -f -- "$output"
    vm_host_error 'container exited without the required output marker'
    return 1
  fi
  rm -f -- "$output"
  printf 'DOCKER_CONTAINER_OK\n' || return 1
}

vm_host_smoke() {
  local selected_workspace="" model="" arg debug=0
  while (($#)); do
    arg="$1"; shift
    case "$arg" in
      --workspace) (($#)) || { vm_host_error '--workspace requires a value'; return 2; }; [[ -z "$selected_workspace" ]] || { vm_host_error '--workspace may appear only once'; return 2; }; selected_workspace="$1"; shift ;;
      --model) (($#)) || { vm_host_error '--model requires a value'; return 2; }; [[ -z "$model" ]] || { vm_host_error '--model may appear only once'; return 2; }; model="$1"; shift ;;
      --debug) (( debug == 0 )) || { vm_host_error '--debug may appear only once'; return 2; }; debug=1 ;;
      *) vm_host_error "unsupported smoke argument: $arg"; return 2 ;;
    esac
  done
  [[ -n "$selected_workspace" && -n "$model" ]] || {
    vm_host_error 'usage: lab-vm smoke --workspace <fresh-workspace> --model openai/<model-id>'
    return 2
  }
  vm_host_validate_model "$model" || return 2
  VM_HOST_DEBUG="$debug"
  vm_host_require_kvm || return 1
  vm_host_require_commands || return 1
  local home state_root workspace
  home="$(vm_host_account_home)" || { vm_host_error 'could not resolve invoking account home'; return 1; }
  state_root="$home/.local/state/little-mester/v3-smoke"
  workspace="$(vm_host_validate_workspace "$selected_workspace" "$VM_HOST_SCRIPT_ROOT" "$state_root")" || return 1
  vm_host_check_workspace_filesystem "$workspace" || return 1
  if vm_host_is_under "$VM_HOST_SCRIPT_ROOT" "$workspace"; then
    vm_host_error 'candidate launcher and transitive source must remain outside the exported workspace'
    return 1
  else
    local under_status=$?
    (( under_status == 1 )) || return 1
  fi
  local start_time run_id vm_name ssh_port uid pubkey remaining auth_wait
  VM_HOST_AUTH_STARTED=0
  start_time=$SECONDS
  state_root="$(vm_host_prepare_state_root "$home")" || return 1
  vm_host_check_run_capacity "$state_root" || return 1
  VM_HOST_RUN_DIR="$(vm_host_create_run_dir "$state_root")" || { vm_host_error 'could not allocate a fresh private run directory'; return 1; }
  run_id="${VM_HOST_RUN_DIR##*/}"
  trap 'vm_host_exit_cleanup' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 129' HUP
  printf 'Run state: %s\n' "$VM_HOST_RUN_DIR" || return 1
  uid="$(id -u)" || { vm_host_error 'could not resolve invoking UID'; return 1; }
  vm_name="v3-smoke-${run_id//[^A-Za-z0-9-]/}"
  vm_name="${vm_name:0:31}"
  ssh-keygen -q -t ed25519 -N '' -C "little-mester-v3-$run_id" -f "$VM_HOST_RUN_DIR/id_vm_control" || {
    vm_host_error 'could not generate run-owned SSH control key'
    return 1
  }
  chmod 0600 "$VM_HOST_RUN_DIR/id_vm_control" || return 1
  pubkey="$(<"$VM_HOST_RUN_DIR/id_vm_control.pub")" || { vm_host_error 'could not read run-owned SSH public key'; return 1; }
  vm_host_write_cloud_seed "$VM_HOST_RUN_DIR" "$vm_name" "$uid" "$pubkey" || return 1
  vm_host_prepare_disk "$VM_HOST_RUN_DIR" || return 1
  vm_host_start_proxy "$VM_HOST_RUN_DIR" || return 1
  vm_host_start_virtiofs "$VM_HOST_RUN_DIR" "$workspace" || return 1
  ssh_port="$(vm_host_free_port)" || { vm_host_error 'could not allocate loopback SSH port'; return 1; }
  vm_host_start_qemu "$VM_HOST_RUN_DIR" "$vm_name" "$workspace" "$ssh_port" || return 1
  vm_host_wait_ssh "$VM_HOST_RUN_DIR" "$ssh_port" || return 1
  vm_host_provisioning_ready "$VM_HOST_RUN_DIR" || return 1
  printf 'VM_UP\n' || return 1
  remaining=$((VM_HOST_TOTAL_TIMEOUT - (SECONDS - start_time)))
  auth_wait="$(vm_host_browser_auth_budget "$remaining")" || return 1
  vm_host_browser_auth_smoke "$VM_HOST_RUN_DIR" "$model" "$auth_wait" || return 1
  vm_host_model_smoke "$VM_HOST_RUN_DIR" "$model" || return 1
  vm_host_docker_smoke "$VM_HOST_RUN_DIR" || return 1
  if (( SECONDS - start_time > VM_HOST_TOTAL_TIMEOUT )); then
    vm_host_error "smoke exceeded ${VM_HOST_TOTAL_TIMEOUT}s total budget"
    return 1
  fi
  VM_HOST_SMOKE_COMPLETE_PENDING=1
}

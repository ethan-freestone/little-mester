# Owner-run persistent-parent M1a acceptance

> **Archived; do not run.** The public `lab-vm parent` route and
> `tools/vm-owner-acceptance --parent-accept` entrypoint have been retired.
> Commands and procedures below describe historical behavior only and are not
> supported ways to operate, reset, migrate, or inspect an owner VM. No owner
> disk, state, installed service, workspace, or credential is authorized for
> inspection or change by this archived procedure. Use the named-profile
> lifecycle only for a separately authorized profile operation.

**Owner action only.** This procedure installs trusted code and starts a real VM. The
agent must not run it. The owner-reported QEMU/qemu-img scratch PASS ×2 is compatibility
evidence only. NVIDIA timing remains separately pending.

## M1/M2 fresh-parent owner acceptance (reviewed candidate)

Use this only after the candidate commit has passed required hosted exact-SHA CI and the
owner has reviewed the exact diff. This command is deliberately separate from the
historical M1a/M1b recovery procedure below. When normal identity validation succeeds, it
stops only the identity-verified existing parent, retains its state as a private retired
bundle, and provisions through the ordinary protected `up` path. If the parent is
`AMBIGUOUS`, it offers a separate owner-authorized `factory-reset` for only the fixed Little
Mester persistent-parent state directory. That path requires exact inventory confirmation,
refuses unexpected mounts/resources, a held lifecycle lock, or any holder of the parent lock,
virtual disk, or seed, then removes only the isolated VM state; it never touches the protected
installation, repository, or other host paths.

If an owner-approved fresh start fails and leaves a provisioned `STOPPED` parent, rerunning
this acceptance command does **not** retire or reprovision it. The runner requires a unique
private report tying this candidate to the completed reset and owner-approved provisioning
attempt (including an interrupted start), verifies the
current parent and qcow2 disk identity/capacity, and asks for confirmation naming the exact
run and disk device/inode. The protected `up` then rechecks that disk identity under the
lifecycle lock before retrying. Missing or conflicting provenance blocks without lifecycle
changes. Re-running after an interrupted retry uses the resulting attempt's identity-bound
evidence. If interruption occurs before a disk is created, a fresh attempt can continue from
the recorded reset approval. If a disk exists but its identity was not durably recorded in
the private report, the runner blocks rather than claiming that disk as the replacement.
No factory reset, retirement, resize, or replacement is implied by a same-disk resume.
A completed owner-approved factory reset is the reconciliation boundary: older private
replacement reports are preserved and marked superseded in the new report, while
unverifiable evidence newer than that reset still blocks.

```sh
set -euo pipefail
REPO="$HOME/Development/little-mester"
SHA='<exact-reviewed-40-character-commit-sha>'
cd "$REPO"
test "$(git rev-parse "$SHA^{commit}")" = "$SHA"
test -z "$(git status --porcelain)"

# Protected root-owned install. This may request sudo for installation only.
tools/vm-owner-acceptance --install --sha "$SHA" --repo "$REPO"
I="/opt/little-mester/v3/$SHA"

# The single complete owner acceptance command. On AMBIGUOUS it presents the explicit
# factory-reset confirmation before fresh provisioning; after a provenance-verified failed
# first start it offers an identity-bound same-disk resume instead. Select an OpenAI model ID
# that the owner is authorized to use; it is not an API key or credential.
"$I/lab-vm" parent accept --milestone M2 --repo "$REPO" --model 'openai/<model-id>'
```

Keep the terminal interactive and use a host-supported `TERM`. The runner prompts for
the exact old-parent retirement phrase or (for `AMBIGUOUS`) the exact fixed-path factory-reset
inventory phrase, fresh-provision approval, browser authentication,
plain SSH checks, selected-terminal profile and harmless OSC-52 observation, protected
TUI/model responses, and ordinary stop/up approval. Do not paste OAuth URLs, tokens,
credentials, or conversation text into the report. Each attempt writes a private,
sanitized JSON report below `/run/user/<uid>/little-mester-vm-acceptance/`; only
`M2_OWNER_ACCEPTANCE_PASS` with every required gate `PASS` is conclusive. A BLOCKED/FAIL
result preserves the VM and report for diagnosis; rerun the same command to resume when
the stated checkpoint allows it. Do not manually edit or remove VM state or report files.

The automated positive-path test uses simulated human/model evidence and validates only
orchestration. It is not owner acceptance. The real owner must complete browser consent,
the selected OpenAI model interaction, target-terminal clipboard canary, and host VM
lifecycle. If changes touch protected guest assets or provisioning, the owner must push
the reviewed commit and obtain the required exact-SHA hosted CI before installation.

The report contains a separate `m1_revalidation` gate. It passes only when checks on this
replacement VM establish identity, duplicate-up idempotence, two pinned SSH reconnections,
live recovery refusal, clean stopped recovery/reconciliation previews, ordinary same-disk
stop/up with a fresh run ID, and workspace-canary persistence. It does not repeat destructive
stale-boot recovery; prior owner-accepted M1a/M1b destructive evidence remains historical.

## Historical M1b/M1a recovery procedure (not part of fresh-parent M2 flow)

This procedure is retained as historical evidence for its specifically identified old
parent. Do not run it as part of the fresh-parent M1/M2 flow above or against the new
replacement. Only follow it if the owner separately decides to resume that exact historical
recovery, after verifying its state-specific identity and authorization. It does not
authorize manual state repair, forced process termination, or disk replacement. On any
unexpected identity, status, return code, scan result, or artifact, stop and preserve
evidence.

Set `FINAL_SHA` to the reviewed commit after its exact-SHA GitHub Actions run passes:

```sh
set -euo pipefail
REPO="$HOME/Development/little-mester"
FINAL_SHA='<exact-reviewed-40-character-sha>'
cd "$REPO"
test "$(git rev-parse "$FINAL_SHA^{commit}")" = "$FINAL_SHA"
test -z "$(git status --porcelain)"
tools/vm-owner-acceptance --install --sha "$FINAL_SHA" --repo "$REPO"
I="/opt/little-mester/v3/$FINAL_SHA"
"$I/lab-vm" preflight
```

Stop unless the exact-SHA installation and direct installed preflight both pass. `preflight`
does not require sudo; the reconciliation preview will authenticate sudo separately. The
preview creates and removes one disposable same-filesystem scratch file for its positive
control; it does not change the VM state or retained disk.

### M1b — Explicit stale-boot reconciliation

```sh
"$I/lab-vm" parent status --json
"$I/lab-vm" parent reconcile --dry-run --json
```

Before authorizing execution, require the expected historical run
`6ba127f894aa49bcaf4b49a99c068b57`, disk device/inode `55:10406584`, virtual capacity
64 GiB, `status=RECONCILABLE`, `action=reconcile`, a complete privileged-procfs scan,
successful positive control, and `unexpected_holders=0`. The helper must affirm descriptor
and file-mapping coverage and native-host PID/user namespace visibility. It does not prove
that a privileged host process cannot open the disk after this point-in-time scan. Any
refusal (including `RECONCILIATION_PENDING`), changed identity, incomplete coverage, holder,
or unexpected status is a hard stop; do not improvise or rerun lifecycle commands.

After reviewing that preview, the owner explicitly authorizes the privileged installed
scanner and reconciliation by running:

```sh
"$I/lab-vm" parent reconcile --execute --json
"$I/lab-vm" parent status --json
"$I/lab-vm" parent recover --dry-run --json
"$I/lab-vm" parent reconcile --dry-run --json
```

Require completed reconciliation, `STOPPED`, the same retained disk identity/capacity,
verified cleanup, recovery `action=none`, and a harmless repeated preview (`action=none`,
`status=STOPPED`). The private run-scoped audit must preserve the old run and child/target
identities without copying one-time gate tokens; historical boot IDs remain unchanged.
No historical PID may be signalled. Stop on any failed command or mismatch and preserve
the pending audit/artifacts for inspection; do not manually finish cleanup.

### M1a — Original disk, ordinary stop and restart

Use the existing guest canary; do not replace it with a new value. Start the parent at its
existing capacity and verify the status shows the original disk device/inode and a fresh
run ID:

```sh
"$I/lab-vm" parent up --capacity-gib 64
"$I/lab-vm" parent status --json
"$I/lab-vm" parent ssh
```

In the guest, verify the known existing value, then exit SSH normally:

```sh
cat /home/mester/workspace/.phase1-parent-canary
# Must print exactly: m1a-persistence-canary
exit
```

Reconnect and verify the same content again. Record run, supervisor, QEMU and disk identity;
invoke duplicate `parent up --capacity-gib 64`, then recheck status. Require unchanged run
and child identities and no second managed writable QEMU. Stop immediately if any differ.

```sh
"$I/lab-vm" parent ssh
cat /home/mester/workspace/.phase1-parent-canary
exit
"$I/lab-vm" parent up --capacity-gib 64
"$I/lab-vm" parent status --json
"$I/lab-vm" parent stop
"$I/lab-vm" parent status --json
"$I/lab-vm" parent recover --dry-run --json
```

Require ordinary graceful stop success within the shared 90-second completion budget,
`STOPPED`, same disk identity, verified stopped children, no transient QMP/proxy/supervisor
artifacts, and recovery `action=none`. A timeout is failed acceptance even if later status
looks stopped. Do not signal or manually clean anything.

Restart the same disk, confirm a new run ID and unchanged disk/canary, then stop cleanly
again unless the owner deliberately chooses to retain the accepted VM:

```sh
"$I/lab-vm" parent up --capacity-gib 64
"$I/lab-vm" parent status --json
"$I/lab-vm" parent ssh
cat /home/mester/workspace/.phase1-parent-canary
exit
"$I/lab-vm" parent stop
"$I/lab-vm" parent status --json
"$I/lab-vm" parent recover --dry-run --json
```

M1b closes only after real-host reconciliation succeeds and its audit is verified. M1a
closes only after this original-disk ordinary stop/restart sequence passes with the historical
canary intact. Local tests, Sol review, CI, and scratch scanner controls are readiness
evidence, not owner acceptance.

## Owner evidence log

- Candidate `24d307089c3931687ea3c07bcc6fa51a303e3be1` started the persistent parent in
  approximately 9 seconds (`run_id=1e65b748de8d76ca27daa92eac1b7cbe`). The owner reports
  that it remains RUNNING across multiple SSH connections and SSH authentication succeeds.
- **M1a remains pending:** after the Ubuntu shell prompt appears, typed commands are echoed
  but produce no visible execution/output. The owner reproduced this across multiple SSH
  connections: both Enter and Ctrl+J after `echo $((19+23))` produce no `42` or subsequent
  prompt. This does not support a simple CR-to-NL-only explanation. Diagnose the interactive
  SSH I/O path before continuing lifecycle/persistence acceptance. No agent-side VM
  interaction or acceptance is implied by this report.
- Offline production-path probe: the pinned `parent_ssh_plan()` and
  `_run_interactive_ssh()` successfully execute a harmless shell arithmetic command over a
  real local `sshd` and controlling PTY (repeated three times). This verifies host-side PTY
  allocation, inherited terminal descriptors, and shell input/output in the fixture; it
  does not reproduce the owner guest or identify its runtime cause. In particular, the
  regression proves shell execution from the separate `42` output but does not establish
  whether the owner's typed-text echo is local or guest PTY echo. No SSH policy change is
  justified by this evidence.

### Next owner diagnostic: separate local echo from remote PTY echo

Production `parent ssh` inherits fd 0/1/2 into OpenSSH and requests `-tt` with an interactive
shell; the Python runner does not itself read, transform, or echo input. The local-sshd test
attaches those streams to a PTY and writes input through its master. Those facts narrow the
host path but cannot establish whether the owner guest receives the newline or where the
visible echo originates.

Using the **same protected installed candidate that started the still-running parent**, open
a fresh local terminal and reconnect only. This toggles only the local terminal's echo flag
for the duration of the SSH process; it does not change guest termios, write files, or run
`up`, `stop`, or `recover`. Save and restore the original local terminal state even on
interrupt:

```bash
saved_stty=$(stty -g </dev/tty)
restore_stty() { stty "$saved_stty" </dev/tty; }
trap restore_stty EXIT HUP INT TERM
stty -echo </dev/tty
"$INSTALL_ROOT/lab-vm" parent ssh
restore_stty
trap - EXIT HUP INT TERM
```

At the Ubuntu prompt, type `printf 'GUEST-SHELL-EXECUTED-731\\n'` and press Enter. Report
whether the typed characters were visible, whether the `GUEST-SHELL-EXECUTED-731` output
appeared, and whether a new prompt appeared. With local echo disabled, visible typed
characters are evidence of echo returned through SSH (normally the guest PTY); the unique
output marker proves shell execution. Remote PTY echo may itself be disabled, so absence of
visible characters alone cannot prove input was not delivered. Do not share credentials or
unredacted logs. This diagnostic does not establish M1a acceptance.

## 1. Install the reviewed candidate

Use the existing protected deployment mechanism documented in
[`docs/vm-v3-phase1-smoke.md`](vm-v3-phase1-smoke.md#owner-only-execution-procedure):
`tools/vm-owner-acceptance --install`. Do not execute `lab-vm` from a mutable checkout,
use `sudo lab-vm`, manually copy files, or add a development-mode bypass.

From a clean owner clone containing the final reviewed commit:

```sh
set -euo pipefail
REPO="$HOME/Development/little-mester"
CANDIDATE_SHA='24d307089c3931687ea3c07bcc6fa51a303e3be1'
cd "$REPO"
test "$(git -C "$REPO" rev-parse "$CANDIDATE_SHA^{commit}")" = "$CANDIDATE_SHA"
test -z "$(git -C "$REPO" status --porcelain)"
tools/vm-owner-acceptance --install --sha "$CANDIDATE_SHA" --repo "$REPO"
INSTALL_ROOT="/opt/little-mester/v3/$CANDIDATE_SHA"
namei -l "$INSTALL_ROOT/lab-vm" \
  "$INSTALL_ROOT/lib/vm/parent-launcher.py" \
  "$INSTALL_ROOT/lib/vm/parent-supervisor.py" \
  "$INSTALL_ROOT/agent/opencode/plugins/little-mester-exit-confirm/tui.tsx"
"$INSTALL_ROOT/lab-vm" preflight
```

The existing installer streams an exact allowlisted Git archive to its protected worker,
installs under a new SHA-specific `/opt/little-mester/v3/` path, rejects symlinks and
unexpected entries, enforces root-owned non-writable ancestry and file modes, verifies
every installed byte against the pinned Git commit, then runs installed read-only
preflight. Its inventory includes the parent modules and protected plugin assets. It
does not run smoke or start a VM. It writes a private acceptance report outside the
checkout and changes neither the development checkout, legacy VM, nor parent VM data.

`--install` refuses to overwrite an existing SHA path. If it already exists, use
`tools/vm-owner-acceptance --preflight --sha "$CANDIDATE_SHA" --repo "$REPO"` and
proceed only on PASS. Preserve a partial or failed installation for owner inspection;
never chmod, overwrite, delete, or create a parallel launcher. A different reviewed SHA
uses a new path and leaves prior installations untouched. The persistent parent data is
separate user-owned state at `~/.local/state/little-mester/parent-v3/default`.

## 2. Preflight and competing-writer checks

```sh
"$INSTALL_ROOT/lab-vm" parent status --json
```

An existing provisioned parent must report validated **STOPPED**. Fresh state may report
**NOT_CREATED** or **UNPROVISIONED**. Stop on **STARTING**, **RUNNING**, or **AMBIGUOUS**.
Do not change existing state.

If the disk exists, this read-only device/inode scan must print no open-writer candidate:

```sh
DISK="$HOME/.local/state/little-mester/parent-v3/default/disk.qcow2"
if [[ -e "$DISK" ]]; then
  python3 - "$DISK" <<'PY'
import glob, os, sys
disk = os.stat(sys.argv[1])
unreadable = []
for proc in glob.glob('/proc/[0-9]*'):
    pid = proc.rsplit('/', 1)[-1]
    try:
        owner = os.stat(proc).st_uid
    except (FileNotFoundError, ProcessLookupError):
        continue
    if owner not in (0, os.getuid()):
        continue
    try:
        descriptors = list(os.scandir(proc + '/fd'))
    except (FileNotFoundError, ProcessLookupError):
        continue
    except PermissionError:
        unreadable.append(pid)
        continue
    for descriptor in descriptors:
        fd = descriptor.path
        try:
            opened = os.stat(fd)
            if (opened.st_dev, opened.st_ino) == (disk.st_dev, disk.st_ino):
                try:
                    exe = os.path.basename(os.readlink(proc + '/exe'))
                except (FileNotFoundError, PermissionError, ProcessLookupError):
                    exe = 'unavailable'
                print(f'open disk writer candidate: pid={pid} exe={exe}')
        except (FileNotFoundError, ProcessLookupError):
            pass
        except PermissionError:
            unreadable.append(pid)
if unreadable:
    print('cannot verify open descriptors for PIDs: ' + ','.join(sorted(set(unreadable))))
    raise SystemExit(2)
PY
fi
```

Stop for inspection if a writer is reported. Refuse stale QMP/proxy artifacts without
removing them:

```sh
STATE_DIR="$HOME/.local/state/little-mester/parent-v3/default"
for artifact in qmp.sock proxy.port; do
  if [[ -e "$STATE_DIR/$artifact" || -L "$STATE_DIR/$artifact" ]]; then
    echo "REFUSED: inspect existing parent artifact $STATE_DIR/$artifact" >&2
    exit 2
  fi
done
```

Check a prior SSH-port listener with:

```sh
if [[ -e "$STATE_DIR/ssh_port" || -L "$STATE_DIR/ssh_port" ]]; then
  if [[ ! -f "$STATE_DIR/ssh_port" || -L "$STATE_DIR/ssh_port" ]]; then
    echo "REFUSED: ssh_port is not a regular non-symlink file" >&2
    exit 2
  fi
  PORT="$(cat "$STATE_DIR/ssh_port")"
  if [[ ! "$PORT" =~ ^[0-9]{1,5}$ ]]; then
    echo "REFUSED: ssh_port is not a decimal TCP port" >&2
    exit 2
  fi
  PORT=$((10#$PORT))
  if (( PORT < 1024 || PORT > 65535 )); then
    echo "REFUSED: ssh_port is outside the valid unprivileged TCP port range" >&2
    exit 2
  fi
  command -v ss >/dev/null
  LISTENERS="$(ss -H -ltn)"
  if awk -v p="$PORT" '$4 ~ (":" p "$") { print; found=1 } END { exit found ? 0 : 1 }' <<<"$LISTENERS"; then
    echo "REFUSED: listener remains on prior parent SSH port $PORT" >&2
    exit 2
  else
    AWK_STATUS=$?
    if (( AWK_STATUS != 1 )); then
      echo "REFUSED: could not reliably inspect prior parent SSH port $PORT" >&2
      exit 2
    fi
  fi
fi
```

Stop if any check fails. Use capacity 64 for a fresh parent; for an existing STOPPED disk
use its current `disk.virtual_capacity_gib` (up does not resize).

## 3. Up, SSH disconnect/reconnect, duplicate-up

```sh
CAPACITY=64
"$INSTALL_ROOT/lab-vm" parent up --capacity-gib "$CAPACITY"
"$INSTALL_ROOT/lab-vm" parent status --json
"$INSTALL_ROOT/lab-vm" parent ssh
```

Expect RUNNING with a validated run ID. In the guest shell:

```sh
cd /home/mester/workspace
printf 'm1a-persistence-canary\n' > .phase1-parent-canary
cat .phase1-parent-canary
exit
```

Confirm the same run remains RUNNING after disconnect, then reconnect and read the canary:

```sh
"$INSTALL_ROOT/lab-vm" parent status --json
"$INSTALL_ROOT/lab-vm" parent ssh
cd /home/mester/workspace
cat .phase1-parent-canary
exit
```

While RUNNING, invoke up again with the same capacity and inspect status:

```sh
"$INSTALL_ROOT/lab-vm" parent up --capacity-gib "$CAPACITY"
"$INSTALL_ROOT/lab-vm" parent status --json
```

Expect the same run ID and disk identity; no second writer. Stop if another run appears
or identity differs.

## 4. Stop, re-up, verify persistence, stop again

```sh
"$INSTALL_ROOT/lab-vm" parent stop
"$INSTALL_ROOT/lab-vm" parent status --json
"$INSTALL_ROOT/lab-vm" parent up --capacity-gib "$CAPACITY"
"$INSTALL_ROOT/lab-vm" parent status --json
"$INSTALL_ROOT/lab-vm" parent ssh
cd /home/mester/workspace
cat .phase1-parent-canary
exit
"$INSTALL_ROOT/lab-vm" parent stop
"$INSTALL_ROOT/lab-vm" parent status --json
```

Expect STOPPED after each stop, then RUNNING after re-up with the same disk device/inode,
a fresh run ID, and unchanged canary. This M1a test is plain SSH; TUI/auth/history are M2.

Provisioning stages have individual bounds (download up to 310 seconds, image conversion
up to 600 seconds, readiness up to 900 seconds); there is no VM lifetime/idle timeout.
Stop on refusal, AMBIGUOUS status, unexpected listener/writer, identity mismatch, or
unverified cleanup. Preserve all state; do not manually signal QEMU, delete files or
repeat up. Stop waits 15 seconds by default; graceful QMP shutdown may continue up to 60
seconds. On timeout, inspect status before retrying.

Return candidate SHA/branch, clean-tree and install/preflight results, host QEMU versions,
status JSONs, disk/run identity comparisons, disconnect/reconnect, duplicate-up, canary,
stop/re-up results and any refusal output. M1a is not full M1 lifecycle acceptance.

## Separate bounded NVIDIA timing probe

This read-only probe does not start a VM. Return its output and all ten timings; it informs
M3 collector choice only.

```sh
set -eu
command -v nvidia-smi
timeout --signal=TERM --kill-after=1 5 \
  nvidia-smi --query-gpu=name,temperature.gpu,utilization.gpu,memory.total,memory.used,memory.free \
  --format=csv,noheader,nounits
for n in 1 2 3 4 5 6 7 8 9 10; do
  /usr/bin/time -f 'sample_wall_seconds=%e' timeout --signal=TERM --kill-after=1 5 \
    nvidia-smi --query-gpu=name,temperature.gpu,utilization.gpu,memory.total,memory.used,memory.free \
    --format=csv,noheader,nounits >/dev/null
done
timeout --signal=TERM --kill-after=1 5 nvidia-smi --version
```

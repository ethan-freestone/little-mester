# Native workspace adapter refusal diagnostics

The post-exec verifier in `lib/vm/system-vm-workspace.py` runs before systemd
accepts the native `virtiofsd` process as `MainPID`. A generic refusal does not
identify which check failed. Until an owner-side reproduction reports a specific
check, preserve every verifier predicate; do not change kernel compatibility,
namespace, identity, cgroup, executable, or descriptor policy speculatively.

The checks protect separate invariants:

- `build_virtiofsd_argv()` supplies the reviewed daemon arguments directly to
  `os.execve()`; `executable` pins the resulting process to the binary in the
  signed runtime. The `argv` verifier and readiness scan observe Linux's
  `/proc/PID/cmdline` representation, which is not itself an immutable exec
  record. Keep exact argument enforcement until a concrete observed difference
  establishes whether the representation or the invocation is at fault.
- `uid`, `gid`, `supplementary-groups`, `uid-map`, `gid-map`, and `setgroups`
  enforce the mapped service identity without inherited group access.
- `user-namespace` proves the daemon is in the intended user namespace.
- `notify-socket` prevents the daemon from inheriting the adapter's systemd
  readiness channel.
- `cgroup` keeps the child in the bootstrap service's lifecycle boundary.
- `lock-descriptors` preserves the approved lifecycle and runtime-update locks
  across exec.

The adapter passes the builder's list directly to `os.execve()`. EOF on its
close-on-exec pipe is not a procfs-readiness barrier: Linux closes CLOEXEC
descriptors in `begin_new_exec()` before `exec_mmap()` installs the new mm, and
ELF later initializes argv/environment boundaries in `create_elf_tables()`.
During that interval `/proc/PID/exe` can still identify the inherited adapter
image; after the new mm is installed, `/proc/PID/cmdline` and `/proc/PID/environ`
can still return zero bytes. The verifier now waits only for those incomplete
observations, under the existing 12-second startup deadline, and transfers
MainPID only after exact argv and every existing identity/isolation predicate
pass. A NUL-only cmdline read or any non-empty argument mismatch is still a
refusal. Upstream virtiofsd 1.15.0 later forks in its namespace sandbox, but
that happens after this exec and does not by itself explain a mismatch in the
checked parent PID's argv. Source: Linux [`begin_new_exec()` in `fs/exec.c`](https://github.com/torvalds/linux/blob/master/fs/exec.c), [`get_mm_cmdline()` and `environ_read()` in `fs/proc/base.c`](https://github.com/torvalds/linux/blob/master/fs/proc/base.c), and [`create_elf_tables()` in `fs/binfmt_elf.c`](https://github.com/torvalds/linux/blob/master/fs/binfmt_elf.c).

## One-profile reproduction

After the diagnostic build is installed through the normal signed update path,
use one owner-approved profile already known to reproduce the refusal. Do not
change its runtime pin, workspace assignment, disk, authentication, kernel, or
packages, and do not reset or reassign it. If it is already stopped, leave it
stopped; perform one public start only:

```bash
PROFILE=ariadne-test-2
./lab vm profiles show "$PROFILE"
# Inspect status; continue only if this profile is already stopped.
./lab vm --profile "$PROFILE" status
# Run exactly once after confirming the stopped state.
./lab vm --profile "$PROFILE" up
```

Run `up` only when the selected profile is already stopped. If it is active,
stop here rather than interrupting it just to collect diagnostics. The owner's
reported successful public `down` followed by refusal already supplies the
required stopped-state reproduction path; do not repeat that cycle unless the
owner separately approves it.

Then collect only the fixed structured verifier records for that profile's
workspace unit and current boot. The unit name uses the owner UID and profile
name as its stable identity:

```bash
OWNER_UID=$(id -u)
PROFILE_ID=$(printf '%s:%s' "$OWNER_UID" "$PROFILE" | sha256sum | cut -c1-12)
WORKSPACE_UNIT="little-mester-vm-profile-${PROFILE_ID}-workspace.service"
sudo /usr/bin/journalctl --boot 0 --unit "$WORKSPACE_UNIT" --no-pager \
  --output=cat --grep='^workspace_diagnostic_v1 ' -n 32
```

For `stage="argv"`, the record now includes `argv_difference`: the first
differing argument index, the expected and observed token (or `null` when that
vector ended), and both vector lengths. The observed token is capped at 128
characters and marked if truncated. This is the bounded detail needed to
identify the exact normal-sized argument mismatch; it does not relax acceptance.
Persistent raw-empty cmdline observations also refuse at the startup deadline
and report an empty observed vector; transient empty reads are not logged as
policy failures. A non-empty mismatch is refused immediately. Persistent empty
environment evidence fails the `notify-socket` predicate after earlier identity
predicates have been evaluated in their existing order.
For other stages, report the fixed stage and, only for a snapshot-read failure,
its normalized errno. Keep the generic refusal and original journal intact. A
stage identifies the observed failed check; it does not by itself establish
causality or authorize relaxing that check. Do not repeat starts merely to
obtain more output.

The arguments are all intentional policy: the inherited listener FD and
`/workspace` root select the endpoint/export, `--sandbox namespace` retains
upstream isolation, and the remaining flags pin submount visibility, inode
handle behavior, and uncached I/O. Do not accept a mismatch wholesale or
special-case a kernel. If the reported token is truncated, retain the process
refusal and provide the bounded record; do not retry the start to collect more.

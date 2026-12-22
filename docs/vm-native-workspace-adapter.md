# Native workspace adapter refusal diagnostics

The post-exec verifier in `lib/vm/system-vm-workspace.py` runs before systemd
accepts the native `virtiofsd` process as `MainPID`. A generic refusal does not
identify which check failed. Until an owner-side reproduction reports a specific
check, preserve every verifier predicate; do not change kernel compatibility,
namespace, identity, cgroup, executable, or descriptor policy speculatively.

The checks protect separate invariants:

- `argv` and `executable` pin the daemon invocation and binary to the reviewed,
  signed runtime.
- `uid`, `gid`, `supplementary-groups`, `uid-map`, `gid-map`, and `setgroups`
  enforce the mapped service identity without inherited group access.
- `user-namespace` proves the daemon is in the intended user namespace.
- `notify-socket` prevents the daemon from inheriting the adapter's systemd
  readiness channel.
- `cgroup` keeps the child in the bootstrap service's lifecycle boundary.
- `lock-descriptors` preserves the approved lifecycle and runtime-update locks
  across exec.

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

Report the `adapter-verification` record's fixed `stage` and, only for a
snapshot-read failure, its normalized errno. Keep the generic refusal and the
original journal intact. A stage identifies the observed failed check; it does
not by itself establish causality or authorize relaxing that check. Do not
repeat starts merely to obtain more output.

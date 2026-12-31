# Ariadne named-profile runbook

**Current disposition: preserve all three Ariadne profiles and their existing
runtime pins.** The owner reports successful same-SHA installation and retained
workspace/disk state on candidate `d4e41a1`; this is owner-reported physical-host
evidence, not independently verified acceptance. The shared control correction
in this worktree is not yet committed, signed, published, or installed.

The owner reports that `ariadne-test-3` installed in six seconds while
`ariadne-test-1` remained active; all three profiles still reference verified
runtime `3582061d95434849395acdff9fc1a7b2af05937f`. `ariadne-test-2` restarted in
152.377 seconds, retained its reassigned workspace C and guest-local disk marker;
`ariadne-test-1` verification passed, and its two workspace markers and guest
disk marker remain accessible. These reports support the exercised operations
only; they do not establish broad isolation, host-reboot recovery, or complete
profile acceptance.

The current blockers are distinct. Two `ariadne-test-2 down` attempts reportedly
refused because `vm-stage-reporting.py` was unavailable, leaving its four
generated units active and preventing the signed control update. The source
correction adds the reporter and host browser-auth bridge to the signed shared
control bundle, makes reporting non-authoritative for stop/cleanup, and adds
bounded startup progress without changing profile pins. Historical runtime
trees with absent volatile SHA locks remain unknown in read-only inventory and
dry-run; only explicit prune may recreate those locks under exclusive leases.
Prune has not been attempted. The owner-reported browser-auth retries still do
not establish the underlying provider/authentication cause; the fixed auth and
cleanup diagnostics are locally tested, but real browser auth has not been
requalified. No profile was repinned, OpenCode upgraded, runtime manually
removed, or hosted workflow dispatched.

Older paragraphs below about the legacy workspace identity refusal and
candidate `0bc7f09d177cdbb9967cd1a95e845d1c5b2fc3c5` are historical. The latest
reported Ariadne workspace reassignments and restarts supersede that refusal as
the current blocker; do not repeat a legacy revalidation unless the current
public CLI specifically refuses and its diagnostic requires it.

## Evidence and limits

- Earlier owner reports included a protected-catalog `sudo: a password is
  required` refusal and the virtiofsd 1.15.0/missing-loader incompatibility.
  The later successful public control update repaired the shared root; neither
  earlier report is the current blocker.
- The reported control update repaired the shared root and retained the damaged
  previous root without changing the pinned runtime, disk, workspace assignment,
  or original development VM. No independent host inspection was performed.
- An earlier start refused because the volatile coordination lock for pinned
  runtime `3582061d95434849395acdff9fc1a7b2af05937f` was absent. Runtime
  consumers may recreate a missing SHA lock; inventory and dry-run remain
  non-mutating, while explicit prune may establish locks under exclusive leases.
  The later owner-reported restart demonstrates the exercised runtime-consumer
  path only; it does not qualify reboot recovery for every operation.
- The earlier workspace refusal was explained by source: legacy schema-2 records
  persisted path/device/inode/mount ID, and live mount observations differed.
  The owner's later reported workspace reassignment/restart supersedes that
  refusal for the exercised profile. Retain native filesystem, Btrfs
  subvolume/file-handle, symlink, ownership/mode, mount-boundary, overlap, and
  race checks; actual Btrfs host-remount qualification remains outstanding.
- Current Ariadne start and persistence evidence is owner-reported as summarized
  above; no independent host inspection or full profile acceptance is claimed.
  Preserve exact diagnostics and all transaction/runtime state on any new
  refusal. Never create a lock manually, remove a marker/journal, replace trust,
  unbootstrap, or retry a different transaction route as a workaround.
- Hosted Run #410 is a hosted KVM qualification baseline only. It is not
  physical-host acceptance, owner authorization, real provider/model evidence,
  or Ariadne evidence.
- The public bootstrap/update routes manage local development trust; they are
  not release-signature verification. The new signer is a root-only,
  host-local Ed25519 identity. Existing enrolled trust is preserved and a
  mismatch refuses unless the owner explicitly requests `--migrate-trust` after
  resolving any interrupted transaction. Migration does not delete the old key
  files. Do not substitute the low-level installer, mutable checkout code, or a
  root shell.
- Exact transaction recovery, when applicable, uses the existing root-staged
  signed artifact and its candidate installer under the currently enrolled
  trust; it does not sign again or require the legacy encrypted key's passphrase.
  Missing, ambiguous, or mismatched marker/journal/staging is a stop condition.
- Hosted named-profile qualification uses the public CLI and creates disposable
  host-local development trust on each ephemeral runner. It needs no external
  signing secret and is not Ariadne or release trust. The earlier named-profile
  integration baseline received earlier independent Sol reviews, but they do not
  cover this current shared-control/auth/liveness/startup-progress correction.
  The hosted broken-to-corrected recovery regression is part of the profile
  integration job but has not run on hosted KVM, and no physical-host acceptance
  is claimed.

## Safe continuation for the reporter-blocked stop

The installed helper reportedly refuses `down` before it reaches systemd because
its optional shared reporter is absent. The normal signed update correctly
refuses while any generated profile unit or job remains active. The minimal
recovery is to ask native systemd to stop the exact reviewed profile unit names,
then use the existing owner-approved signed control update. `systemctl stop`
executes each unit's installed stop policy, including the VM unit's fixed QMP
`ExecStop`, timeout, and control-group handling; do not signal QEMU or remove
runtime artifacts directly.

Use an agreed maintenance window. The owner and administrator must review
`./lab vm profiles list` and `show` for every entry, agree that the names below
are the complete catalog, and record which profiles were running. No owner may
run concurrent lifecycle commands, and no administrator may start or stop a
profile unit outside the exact systemd stop below, until the signed update
completes. The owner must explicitly approve stopping every profile in the
reviewed catalog. Run this as the profile owner; replace `1000` only with the UID
independently confirmed by that owner. If the catalog differs from the reviewed
list, stop and update the reviewed list before proceeding.

```bash
set -euo pipefail
OWNER_UID=1000  # independently confirm; this must equal `id -u` for this owner session
[[ "$OWNER_UID" == "$(id -u)" ]] || { echo "wrong profile-owner session" >&2; exit 1; }
PROFILE_NAMES=(ariadne-test-1 ariadne-test-2 ariadne-test-3)
sudo -v
PROFILE_UNITS=()
for name in "${PROFILE_NAMES[@]}"; do
  prefix=$(printf '%s:%s' "$OWNER_UID" "$name" | sha256sum | cut -c1-12)
  for role in "" -proxy -workspace -metrics; do
    PROFILE_UNITS+=("little-mester-vm-profile-${prefix}${role}.service")
  done
done
sudo /usr/bin/systemctl stop "${PROFILE_UNITS[@]}"
for unit in "${PROFILE_UNITS[@]}"; do
  state=$(sudo /usr/bin/systemctl show --property=ActiveState --value "$unit")
  case "$state" in
    inactive|failed) ;;
    *) echo "STOP: $unit remains $state" >&2; exit 1 ;;
  esac
done
./lab vm control update
```

Approve only the exact full candidate SHA displayed by the public update. Do not
use the low-level installer, a root shell, a different checkout, or a wildcard
unit stop. The signed updater takes its existing maintenance, catalog, and host
admission locks and independently refuses if any profile unit/job is active or
ambiguous. A stop failure or update refusal is a hard stop; preserve all state
and diagnostics rather than trying another route. Use a clean checkout of the
final independently reviewed, committed candidate, and verify its full SHA
before the update. The exact generated profile unit names do not include the
singleton/default VM or the original `feat/vm-approach` development VM.

After a successful update, use public `down` for each profile that was stopped
so the corrected helper performs guarded stale-artifact cleanup. Restart only
profiles recorded as running before maintenance, using their existing workspace
assignments and runtime pins (no `--dir`, `--reassign`, install, or runtime
update). Run public `verify`, `status`, and `profiles show`; retain the output.
This session has not operated on Ariadne, installed the candidate, or tested the
recovery route physically.

## Runtime inventory and safe reclamation after reboot

`./lab vm installations` and `./lab vm prune --dry-run` remain read-only. If a
historical SHA's volatile coordination lock is missing after reboot, they report
that runtime unknown/incomplete and do not create the lock. The dry-run can
therefore show fewer eligible candidates and less reclaimable space than apply,
which may establish missing locks and revalidate those trees. This is intentional
and not a reason to create lock files manually. Only the explicit
`./lab vm prune` operation may establish missing locks, and only for unreferenced
candidate trees under exclusive per-SHA deletion leases. It rechecks the
protected catalog, exact runtime manifest/inventory, allocated size, and
generated systemd units/jobs. A mapped active profile is attributed to its
verified runtime pin; a pending, unmapped, mismatched, unsafe, or otherwise
ambiguous unit keeps the runtime unknown/busy. Eligible candidates are displayed
and deletion requires an interactive `DELETE <plan digest>` confirmation bound
to their full SHAs and relevant metadata; the full list and reclaimable size
remain visible. Changed references, identity, size, manifest, or liveness aborts
before quarantine. Do not run prune just to normalize locks. Actual pruning and
physical post-reboot reclamation remain unqualified and have not been attempted
on Ariadne.

## Shared virtiofs-root prerequisite repair

The owner reports that the earlier control update already succeeded on Ariadne.
This is owner evidence, not an independently inspected host transaction. Do not
repeat that old candidate merely to repair the virtiofs root. The current shared
control candidate is needed to install the missing reporter/auth bridge and
progress fixes, not to revalidate an already-reassigned workspace. It can be
installed only after the generated profile services/jobs are gracefully stopped
as described above. Do not update/downgrade the host virtiofsd package, hand-edit
the root, or rebuild/recreate a profile.

For the owner-reported successful repair, the control update staged and validated
the shared root and the old damaged root was retained. For a future independent
root diagnostic, and only after any interrupted transaction has been reviewed,
the same public route is:

```text
./lab vm control update
```

Review and approve the exact displayed candidate SHA. The update stages the
shared root, validates its inventory, and executes the daemon's version probe
inside that isolated root before publication. If validation fails, the current
published root is retained. This control update does not change the profile's
pinned runtime SHA, disk, workspace assignment, trust, or the original
`feat/vm-approach` VM. If the operation is interrupted, stop and preserve the
marker, journal, and staging; after administrator verification of the matching
transaction, resume only with:

```text
./lab vm control update --recover
```

The earlier signed root correction installed a separate shared workspace adapter
and centralized the reviewed daemon-version check in the shared
`runtime-root.py` verifier. The named profile therefore consults control-plane
policy for the host daemon instead of the `3582061` runtime's older
workspace-policy copy. A successful control update is intended to allow the
existing profile pin to remain unchanged while it accepts the reviewed
1.15.0 daemon; do **not** run `profile update --sha` for this repair. The update
still preserves the profile's disk, workspace assignment, trust, and original
`feat/vm-approach` VM. Startup does not repair the shared root automatically.
That historical root repair does not by itself establish physical-host startup,
guest I/O, or owner acceptance. The later owner-reported restarts are recorded at
the top of this runbook and remain unverified by this session.

## New profile installation (not the Ariadne resume path)

The Ariadne profile already exists; do not use this new-install flow to resume
it. For a different, newly authorized profile, use a reviewed clean checkout and
record its exact full commit SHA before install. A new install defaults to
committed `HEAD`; `--sha` selects an exact locally available commit. Reinstalling
an existing profile does not retarget it. An explicit update requires a
separately reviewed compatible SHA and a stopped profile; it performs no
guest/disk migration. Keep the legacy
`feat/vm-approach` development VM untouched. Use an owner-chosen workspace path
and do not enable recursive repository sharing unless explicitly approved.

```text
./lab vm prepare-dependencies production
./lab vm profiles list
git rev-parse --verify 'HEAD^{commit}'
./lab vm --profile <new-profile> --sha <reviewed-40-character-commit> install
./lab vm --profile <new-profile> up --dir /owner/approved/workspace
./lab vm --profile <new-profile> verify
./lab vm --profile <new-profile> accept
```

Replace each placeholder with its approved literal value; do not paste the
angle-bracket placeholders. Run the sequence only after the reviewed
candidate is committed, the owner/admin explicitly approve the selected local
development-trust route, bootstrap completes, helper authorization succeeds
noninteractively, and the owner approves the workspace and lifecycle. The
dependency command previews declared prerequisites
and waits for explicit approval before package changes. If `profiles list`
reports `sudo: a password is required`, stop and have the administrator
diagnose narrow helper authorization and owner enrollment; do not infer that
bootstrap is absent or weaken sudoers. `verify` does not grant acceptance.
`accept` asks for exact typed confirmation bound to the profile and pinned
runtime; it may start, stop and restart that profile, and successful acceptance
leaves it running. If any preflight or verification refuses, retain the
diagnostic and stop for review. The former `./lab vm system accept` route is
retired; do not substitute another VM or legacy disk for this profile.

For a later, separately reviewed compatible runtime, use the distinct explicit
update operation only while the profile is stopped:

```text
./lab vm --profile ariadne-test-1 --sha <reviewed-compatible-40-character-commit> update
./lab vm --profile ariadne-test-1 verify
```

It changes only the protected runtime pin when the fixed API contract passes;
disk, workspace, settings and authentication state are retained. Incompatible
candidates refuse without mapping changes. Do not use reset/remove as an update
workaround.

## Reversible host unbootstrap and repeat first use

Unbootstrap is optional and is deliberately unavailable while any named profile,
profile service/job, or incomplete control transaction remains. If the preview
refuses, stop: do not delete profile data or clear a marker to make unbootstrap
pass. The original `feat/vm-approach` VM is not a cleanup target.

From the same clean committed checkout whose full SHA is installed, first inspect
the read-only plan:

```text
./lab vm unbootstrap --preview
```

Review every action and the listed preserve actions. Applying recomputes the plan
under the protected installer locks and asks for explicit yes/no approval after
showing the current plan:

```text
./lab vm unbootstrap --apply
```

The protected installer refuses if the plan changed. It restores journaled
pre-bootstrap files and removes only verified
profile-control-managed assets. It preserves profile data/workspaces, immutable
runtime trees, shared VM packages and substrate, unrelated host state, the
original development VM, enrolled trust, and the root-only local development
signing identity. Owner group membership and the workspace helper are removed
only when their ownership evidence and current identity still match. The
reusable `lm-vm-control` group, `/etc/little-mester-vm` directory,
and code-update lock remain as shared host substrate; pre-existing or newly
shared state is preserved. A legacy control install without a committed
pre-bootstrap journal is not guessed at: preview refuses and preserves it for
administrator review.

If an unbootstrap transaction is interrupted, retain its marker and journal and
use only the explicit recovery route after reviewing the same host:

```text
./lab vm unbootstrap --recover
```

Recovery displays the exact interrupted transaction ID and requires a yes/no
approval at the terminal.
If ownership evidence is missing/ambiguous, a target drifted, or profiles remain,
stop and ask the administrator to inspect it. Never remove transaction files by
hand. To use profiles again after a successful unbootstrap, repeat the normal
dependency preview and `./lab vm bootstrap` steps above. The local bootstrap
uses the committed Git objects in that clean checkout; it does not need to fetch
from GitHub. Hosted CI creates disposable host-local trust on ephemeral runners
and does not use Ariadne's trust.

If local acceptance is interrupted during its restricted-sudo probe, the
owner can clean only the exact root-marked temporary account with:

```text
python3 tests/ci-kvm-profile.py --cleanup-host-fixtures
```

Its persistent marker survives reboot; malformed markers or changed account
identity are preserved for administrator review. This local cleanup does not
use the hosted CI `GITHUB_SHA` path.

## Manual acceptance walkthrough and evidence checklist

After command-level acceptance, the owner must separately:

1. Confirm profile name, exact runtime SHA, workspace assignment and final
   running state from `verify`/`profiles show`.
2. Complete the real provider sign-in flow and verify one expected model
   response. Do not record credentials, tokens, prompts or model output.
3. Change a native OpenCode CLI/TUI setting through `Ctrl+P` → **Open
   settings**, then verify `~/.config/opencode/cli.json` persists across a
   profile restart. Do not change root-managed policy or workspace isolation.
4. Check useful host metrics and exercise the TUI. The automated acceptance TUI
   probe submits no prompt and makes no model call.
5. Confirm the original `feat/vm-approach` development VM remains unchanged and
   usable; do not stop, reprovision or cap it as part of this workflow.
6. Record date/host identity, reviewed commit, installed runtime SHA, private
   acceptance report identifier, command outcomes and owner-observed results.
   Redact credentials and private workspace data.

Passing hosted CI does not replace any of these owner observations.

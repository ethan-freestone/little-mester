# Ariadne named-profile runbook

**Current disposition: preserve Ariadne and wait for publication of this
workspace-identity correction.** The owner reports that the public signed
control update on candidate `0bc7f09d177cdbb9967cd1a95e845d1c5b2fc3c5` succeeded,
and startup progressed beyond the prior missing-SHA-lock refusal. It now refuses
because the persistent mapping stores transient workspace device/mount IDs.
That physical-host evidence is owner-reported, not independently verified.

Earlier, an ordinary control update from
`27f5a7e32f5e1a6d04e8ceff6e2f5a7edd69d957` reportedly repaired the shared
virtiofs root, retained the damaged prior root, and preserved Ariadne's pinned
runtime `3582061d95434849395acdff9fc1a7b2af05937f`, disk, workspace assignment,
and original development VM. On `0bc7f09d177cdbb9967cd1a95e845d1c5b2fc3c5`, the
owner reports the same workspace path `/home/ethan/lm-profile-a.C1nTxb`, recorded
device/inode/mount ID `54/23823360/210`, and current `56/23823360/60`; the
current directory is reported as UID 1000, mode 0700, on Btrfs
`/dev/nvme0n1p2[/@home]`. An unchanged path/inode and source spelling do not
establish continuity, so this code does not automatically bless the old record.

Do not create a lock manually, reinstall/reset/remove the profile, change its
runtime pin, edit protected mappings, or clear volatile/transaction state. The
new control update is expected to retain the existing profile and pin; the
owner must explicitly revalidate the same directory through the public CLI.
The new candidate, actual Btrfs remount behavior, guest startup, and physical
acceptance remain unqualified until separately exercised.

## Evidence and limits

- Earlier owner reports included a protected-catalog `sudo: a password is
  required` refusal and the virtiofsd 1.15.0/missing-loader incompatibility.
  The later successful public control update supersedes those as the current
  blocker; it does not establish guest startup or acceptance.
- The reported control update repaired the shared root and retained the damaged
  previous root without changing the pinned runtime, disk, workspace assignment,
  or original development VM. No independent host inspection was performed.
- The first subsequent start refused because the volatile coordination lock for
  pinned runtime `3582061d95434849395acdff9fc1a7b2af05937f` was absent. Runtime
  consumers may recreate a missing SHA lock; read-only verification/inventory
  and prune revalidation intentionally do not. The owner reports the lock fix
  then let startup reach workspace-identity validation.
- The workspace refusal is explained by source: schema-2 legacy records persist
  path/device/inode/mount ID, and current mount observations differ. Those
  fields cannot prove whether this is the same directory after remount. The new
  helper therefore requires explicit revalidation; it retains filesystem,
  Btrfs subvolume, file-handle, symlink, ownership/mode, mount-boundary,
  overlap, and race checks.
- No successful Ariadne VM start, guest I/O, or profile acceptance is evidenced.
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
  integration baseline received an independent Sol review; that review predates
  and does not cover this shared virtiofs/workspace-identity correction. Sol
  Medium reviewed exact source commit
  `f2fd388d11a31619df5a3ca7a0d613d15560f9c1` with no blockers. Final
  `./scripts/validate --serial` passed on that commit (workers=1, 247.988s).
  This is local evidence only; no hosted qualification of this correction or
  physical-host/Ariadne acceptance is claimed.

## Resume the existing profile after the correction is published

The exact reviewed source commit is
`f2fd388d11a31619df5a3ca7a0d613d15560f9c1`. This session did not push or publish
it; the owner must publish it before Ariadne can fetch it. On Ariadne, start
from a clean checkout, fetch the published commit, detach at that exact SHA,
and verify the tree before any host operation:

```text
git fetch origin
test -z "$(git status --porcelain)"
git cat-file -e 'f2fd388d11a31619df5a3ca7a0d613d15560f9c1^{commit}'
git switch --detach f2fd388d11a31619df5a3ca7a0d613d15560f9c1
test -z "$(git status --porcelain)"
git rev-parse --verify 'HEAD^{commit}'
./lab vm profiles show ariadne-test-1
./lab vm control update
./lab vm --profile ariadne-test-1 down
./lab vm --profile ariadne-test-1 up --dir /home/ethan/lm-profile-a.C1nTxb --reassign
./lab vm --profile ariadne-test-1 verify
./lab vm --profile ariadne-test-1 status
./lab vm profiles show ariadne-test-1
```

Confirm the printed HEAD is exactly the reviewed SHA above. Inspect the profile
record before updating. Approve the exact displayed candidate at the ordinary
public control-update prompt. Then stop the existing profile and explicitly
revalidate the same existing directory with `up --dir ... --reassign`; this
establishes a new native-identity baseline without replacing the workspace or
guest data. If other assigned profiles still have legacy workspace records,
start remains blocked until each affected owner has individually revalidated
while stopped. The command may record Ariadne's baseline and then refuse to
start; preserve that diagnostic, do not bypass the gate, and resume only after
all legacy peer records have been revalidated. Do not run `install`, `profile
update --sha`, reset, remove, bootstrap, or a direct installer. The control
update does not change the profile runtime pin. The public route recreates a
missing volatile SHA lock and validates the new workspace identity; read-only
`verify` must follow successful revalidation/start. `status` and `profiles show`
provide post-start state checks. If any step refuses, stop and retain exact
output; do not manufacture lock files or clear `/run`/transaction state. The
original `feat/vm-approach` development VM must remain untouched. If a future
update is interrupted, use only the matching reviewed recovery route after
administrator review of marker, journal, stage, and installed candidate.

## Shared virtiofs-root prerequisite repair

The owner reports that the earlier control update already succeeded on Ariadne.
This is owner evidence, not an independently inspected host transaction or
guest-start result. Do not repeat that old candidate merely to repair the
virtiofs root. The newly published correction still requires one ordinary public
control update before the explicit workspace revalidation above. Do not
update/downgrade the host virtiofsd package, hand-edit the root, or
rebuild/recreate the profile.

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

The signed control update also installs a separate shared workspace adapter
and centralizes the reviewed daemon-version check in the shared
`runtime-root.py` verifier. The named profile therefore consults control-plane
policy for the host daemon instead of the `3582061` runtime's older
workspace-policy copy. A successful control update is intended to allow the
existing profile pin to remain unchanged while it accepts the reviewed
1.15.0 daemon; do **not** run `profile update --sha` for this repair. The update
still preserves the profile's disk, workspace assignment, trust, and original
`feat/vm-approach` VM. Startup does not repair the shared root automatically.
The reported update does not establish physical-host startup, guest I/O, or
owner acceptance. These remain unclaimed until separately exercised and reported.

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
diagnostic; do not switch to `./lab vm system accept`, which targets the fixed
singleton, not this profile.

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
3. Change an ordinary supported setting and verify persistence after restart,
   without weakening enforced permissions, plugins, provider/network policy or
   workspace sharing.
4. Check useful host metrics and exercise the TUI. The automated acceptance TUI
   probe submits no prompt and makes no model call.
5. Confirm the original `feat/vm-approach` development VM remains unchanged and
   usable; do not stop, reprovision or cap it as part of this workflow.
6. Record date/host identity, reviewed commit, installed runtime SHA, private
   acceptance report identifier, command outcomes and owner-observed results.
   Redact credentials and private workspace data.

Passing hosted CI does not replace any of these owner observations.

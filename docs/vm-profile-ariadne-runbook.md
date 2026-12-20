# Ariadne named-profile runbook

**Current disposition: STOP on Ariadne.** The owner-reported attempt installed
candidate `3e36eea18d40d1c7e9f4e08c186583ab630f0b0b` as an immutable runtime and
then refused during profile-host preparation because the singleton workspace
helper differed from the candidate. The exact marker, journal, staged artifact,
and transaction phase are unknown: Ariadne has not been inspected and no host
command has been run here. A missing `/usr/libexec` parent can also be discovered
after a signed transaction has entered `publishing`, so do not infer that no
transaction began. Preserve the runtime, trust, journals, markers, and all
root-only staging. This runbook is guidance, not recovery or acceptance evidence.

## Evidence and limits

- The owner reported `Host prerequisites (production): PASS`, followed by
  `sudo: a password is required` while `./lab vm --profile ariadne-test-1
  install` attempted the protected catalog lookup. This establishes that
  noninteractive helper authorization failed at that point. It does **not**
  establish whether bootstrap is absent, whether group membership is stale, or
  whether other prerequisites are missing.
- Physical-host diagnostics directly established the profile refusal
  `pinned runtime requires the reviewed virtiofsd 1.13.2 loader and interface`,
  host virtiofsd `1.15.0`, and the missing-loader symptom. These establish the
  original compatibility failure, not that a control update is transactionally
  safe or that this correction is effective. The administrator must first
  inspect transaction state as described below.
- No profile install/start or profile acceptance is evidenced on Ariadne.
- The last observed transaction phase and exact failure are unverified. Do not
  delete a marker/journal, replace trust, unbootstrap, or retry ordinary bootstrap
  until the owner/admin has reviewed the protected transaction state.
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
  and does not cover this shared virtiofs correction. This correction passed
  local serial validation. Hosted qualification has not been run, and there is
  no physical-host or Ariadne acceptance evidence.

## Safe next action

After a new candidate is independently reviewed and committed, record its full
SHA and ensure the checkout is clean. Do not run an uncommitted or otherwise
unreviewed checkout on Ariadne. First have the host administrator inspect the
exact marker, transaction journal, stage directory, and installed candidate
installer without modifying them. If they prove one matching signed transaction,
use the explicit recovery route below; do not rebuild it using a new signer.
If no transaction exists, preserve that finding and use the ordinary bootstrap
route only after an explicit trust decision. Do not manually remove the prior
runtime or staging and do not clear state. First review and authorize only the
declared host dependencies:

```text
./lab vm prepare-dependencies production
git status --short
git rev-parse --verify 'HEAD^{commit}'
```

The dependency command previews missing packages and waits for explicit owner
approval; it does not enroll trust or install the helper. If the administrator
confirms there is no interrupted transaction and the owner explicitly chooses
to migrate legacy development trust, use:

```text
./lab vm bootstrap --migrate-trust
```

The route displays the full candidate SHA and explains that this is local
development trust, then asks for an explicit yes/no approval before native sudo
authentication. When `--migrate-trust` is selected, after sudo authentication the
route displays the exact currently enrolled fingerprint and asks for a second
yes/no confirmation before generating or signing with the replacement identity.
The new private key is generated and retained root-only at
`/etc/little-mester-vm-development/profile-control-ed25519.pem`; it is not
copied into the owner home. Migration checks the old enrolled fingerprint under
maintenance locks, refuses active profile services/jobs or transaction
journals, and preserves existing private-key files. This is not a release key or
an independently verified release signature. If the owner/admin does not
approve replacing local development trust, stop; do not use the migration flag.

If this fresh bootstrap refuses, stop and preserve diagnostics; do not manually
clean staging or bypass the public bootstrap route.

The command verifies and stages the signed artifact before running its signed
bootstrap runner, installs the runtime from the exact Git tree proof, prepares
only profile host prerequisites, enrolls the local public key without replacing
existing trust, and runs the production control installer. Named workspace
startup/readiness use the selected immutable runtime's signed helper; profile
bootstrap neither installs nor claims ownership of the singleton's global
`system-vm-workspace.py`. The fixed singleton service, global helper and its
sudoers configure route remain unchanged. It does not touch the legacy
`feat/vm-approach` development VM. It retains root-only staging under
`/run/little-mester-vm-bootstrap` until reboot. Save the candidate SHA and any
diagnostics; do not manually remove staging, control markers, journals, or
unknown files.

The earlier `sudo: a password is required` during profile catalog lookup did
not prove bootstrap was absent. Bootstrap is a separate explicit sudo-authorized
operation; after successful setup, log out and back in so `lm-vm-control` group
membership is refreshed, then run `./lab vm profiles list`. If it still reports
`sudo: a password is required`, stop and have the administrator diagnose the
fixed helper's narrow authorization and owner enrollment. Do not loosen
sudoers, expose credentials, or bypass the helper.

For an interruption after a signed profile-control transaction has begun,
preserve the exact error and root staging path. Once the host admin has reviewed
the matching marker, journal, stage, and installed candidate installer, use only
the recovery route from a clean, reviewed committed checkout:

```text
./lab vm bootstrap --recover
```

It displays the transaction identity, requires an explicit yes/no approval and
native sudo authentication, safely creates `/usr/libexec` only if that optional
shared parent is absent, then resumes the exact root-staged signed bundle under
the existing enrolled trust. It does not sign again or require the legacy
private-key passphrase. If any identity is missing, ambiguous, or mismatched,
stop. For later explicit control-plane updates, use
`./lab vm control update` from a clean reviewed checkout and approve the exact
candidate with the yes/no prompt before native sudo authentication. A trust
mismatch, foreign marker, journal mismatch, or refusal is a stop condition: do
not rotate trust, clear transaction state, or invoke the installer directly. The separate profile `update --sha` changes a stopped profile's
compatible runtime only; it does not update profile control.

## Shared virtiofs-root prerequisite repair

This is a future owner workflow, not authorization to act on the currently
uninspected Ariadne state. Keep the STOP disposition above until an administrator
has inspected the exact marker, journal, staged artifact, and phase, and a clean,
independently reviewed candidate and enrolled trust are available. Do not update
or downgrade the host virtiofsd package, hand-edit the root, or rebuild/recreate
the profile.

If the reviewed candidate's `up`/`verify` diagnostic identifies the shared
virtiofs root or its staged loader as damaged, and the administrator has proved
there is no interrupted transaction, use the existing explicit transaction:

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

The control update alone does **not** make the existing `3582061` profile accept
virtiofsd 1.15.0: that immutable runtime's workspace policy allows only 1.13.2.
After the shared-root repair succeeds, the owner must separately authorize and
apply a compatible runtime update while the profile is stopped before using
1.15.0. For this candidate, the separate command is:

```text
./lab vm --profile ariadne-test-1 --sha <reviewed-candidate-sha> update
```

This explicitly changes the profile's pinned runtime SHA; it is not part of
`control update` and must not be run under an instruction to preserve the pin.
It preserves the existing profile data and workspace but is a separate owner
decision. Never use it as a shared-root repair workaround. Startup does not
repair the shared root automatically. Physical-host startup, guest I/O, and
owner acceptance remain unclaimed until the owner exercises the workflow and
supplies evidence.

## Profile workflow after the trust and candidate blockers are resolved

Use the reviewed clean checkout and record its exact full commit SHA before
install. A new install defaults to committed `HEAD`; `--sha` selects any exact
locally available commit. Reinstalling an existing profile does not retarget it.
An explicit update requires a separately reviewed compatible SHA and a stopped
profile; it performs no guest/disk migration. Keep the legacy
`feat/vm-approach` development VM untouched. Use an owner-chosen workspace path
and do not enable recursive repository sharing unless explicitly approved.

```text
./lab vm prepare-dependencies production
./lab vm profiles list
git rev-parse --verify 'HEAD^{commit}'
./lab vm --profile ariadne-test-1 --sha <reviewed-40-character-commit> install
./lab vm --profile ariadne-test-1 up --dir /owner/approved/workspace
./lab vm --profile ariadne-test-1 verify
./lab vm --profile ariadne-test-1 accept
```

Replace the SHA placeholder with the literal full lowercase SHA; do not paste
the angle-bracket placeholder. Run the sequence only after the reviewed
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

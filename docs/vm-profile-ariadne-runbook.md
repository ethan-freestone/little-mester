# Ariadne named-profile runbook

**Current disposition: STOP on Ariadne until a new candidate is reviewed and
committed and the host administrator confirms the already-approved development-key
fingerprint.** The owner-reported attempt installed candidate
`3e36eea18d40d1c7e9f4e08c186583ab630f0b0b` as an immutable runtime, then refused
at profile-host preparation because the singleton workspace helper differed from
the candidate. Bootstrap did not reach the signed profile-control transaction.
The runtime and any root-only bootstrap staging may remain on Ariadne; preserve
both. This is an owner handoff, not evidence that Ariadne was inspected or
accepted by this agent.

## Evidence and limits

- The owner reported `Host prerequisites (production): PASS`, followed by
  `sudo: a password is required` while `./lab vm --profile ariadne-test-1
  install` attempted the protected catalog lookup. This establishes that
  noninteractive helper authorization failed at that point. It does **not**
  establish whether bootstrap is absent, whether group membership is stale, or
  whether other prerequisites are missing.
- No profile install/start or profile acceptance is evidenced on Ariadne.
- Hosted Run #410 is a hosted KVM qualification baseline only. It is not
  physical-host acceptance, owner authorization, real provider/model evidence,
  or Ariadne evidence.
- The public `./lab vm bootstrap` and `./lab vm control update` routes now
  implement local development-key bootstrap and signed helper updates. They
  are not release bootstrap mechanisms. First-use trust is a host-local
  encrypted Ed25519 key whose fingerprint must be approved by an administrator
  through a separate authenticated channel. Do not use release or Ariadne trust
  as hosted test trust, or substitute the low-level installer, mutable checkout
  code, or a root shell.
- Hosted named-profile qualification now requires separately provisioned
  disposable CI signing trust before candidate/host installation. That key is
  neither the release key nor Ariadne's host-local development trust; the lane
  must not generate or self-enroll its own key. Availability and qualification
  remain unconfirmed.
- The correction has passed independent code review and local validation, but it
  is not yet an approved Ariadne candidate and must not be installed there. The
  preparation refusal is not a completed bootstrap and does not authorize
  clearing staging, replacing the singleton helper, or removing the
  already-installed runtime. Hosted trust availability and hosted qualification
  remain unconfirmed; no hosted rerun has occurred.

## Safe next action

After a new candidate is independently reviewed and committed, record its full
SHA and ensure the checkout is clean. Do not run an uncommitted or otherwise
unreviewed checkout on Ariadne. The failed attempt stopped before the signed
control transaction, so continue through the normal public route with the new
candidate and the existing owner key and administrator-approved fingerprint.
Do **not** use `--recover`: it is only for a matching interrupted signed control
transaction, not this pre-transaction preparation refusal. Do not manually remove
the prior runtime or staging and do not clear state. First review and authorize
only the declared host dependencies:

```text
./lab vm prepare-dependencies production
git status --short
git rev-parse --verify 'HEAD^{commit}'
```

The dependency command previews missing packages and waits for explicit owner
approval; it does not enroll trust or install the helper. Then start bootstrap:

```text
./lab vm bootstrap --trust-fingerprint SHA256:<same-independently-approved-fingerprint>
```

Replace the explanatory fingerprint placeholder with the exact value the
administrator approved; do not type the angle brackets. Use the exact same
keypair and fingerprint that the administrator approved
through the separate authenticated channel; do not generate or enroll a
replacement key. The route checks that this exact fingerprint matches the local
public key and the root-staged key. It displays the full candidate SHA, then
requires the explicit candidate-bound phrase
`BOOTSTRAP PROFILE CONTROL <first-12-characters-of-SHA>`; this avoids retyping
the full SHA without weakening owner authorization. On first key creation, the
command asks twice to set and confirm the encrypted key's passphrase; it then
reuses that confirmed value for the key check and both signatures. With an
existing key, enter the passphrase once per invocation. It is passed to OpenSSL
through an inherited descriptor, not argv, environment, or a file. `sudo -v`
then requests the administrator password if needed; fixed noninteractive root
operations follow that authorization.

The retry signs the new exact Git candidate and installs that new immutable
runtime. It leaves the previously installed `3e36eea18d40d1c7e9f4e08c186583ab630f0b0b`
runtime and any existing `/run/little-mester-vm-bootstrap` staging untouched.
If preparation refuses again, stop and preserve diagnostics; do not switch to
`--recover`, manually clean staging, or bypass the public bootstrap route.

The command verifies and stages the signed artifact before running its signed
bootstrap runner, installs the runtime from the exact Git tree proof, prepares
only profile host prerequisites, enrolls the approved key without replacing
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
preserve the exact error and root staging path. Only use
`./lab vm bootstrap --recover` after confirming that the same clean candidate
SHA and same approved key are selected and a matching signed transaction exists.
The reported preparation refusal occurred before that transaction, so recovery
is not applicable. For later explicit control-plane updates, use
`./lab vm control update` from a clean reviewed checkout, type
`UPDATE PROFILE CONTROL <SHA>`, and provide the existing key passphrase. A trust
fingerprint mismatch, foreign marker, journal mismatch, or refusal is a stop
condition: do not rotate trust, clear transaction state, or invoke the installer
directly. The separate profile `update --sha` changes a stopped profile's
compatible runtime only; it does not update profile control.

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
candidate is committed, host-local bootstrap has completed with the fingerprint
independently approved by the administrator, helper authorization succeeds
noninteractively, and the owner approves the workspace and lifecycle. The dependency command previews declared prerequisites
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

Review every action and the listed preserve actions. The plan digest binds the
authorization to this host snapshot. Only after the plan is understood, pass its
`plan_sha256` as a separate authorization:

```text
./lab vm unbootstrap --authorize <plan_sha256>
```

The protected installer recomputes the plan under its maintenance locks, refuses
if it changed, and then requires the exact digest typed at the terminal. It
restores journaled pre-bootstrap files and removes only verified
profile-control-managed assets. It preserves profile data/workspaces, immutable
runtime trees, shared VM packages and substrate, unrelated host state, the
original development VM, and the owner's local development signing keypair.
Bootstrap-created trust enrollment, owner group membership, and the workspace
helper are removed only when their ownership evidence and current identity still
match. The reusable `lm-vm-control` group, `/etc/little-mester-vm` directory,
and code-update lock remain as shared host substrate; pre-existing or newly
shared state is preserved. A legacy control install without a committed
pre-bootstrap journal is not guessed at: preview refuses and preserves it for
administrator review.

If an unbootstrap transaction is interrupted, retain its marker and journal and
use only the explicit recovery route after reviewing the same host:

```text
./lab vm unbootstrap --recover
```

Recovery requires the exact interrupted transaction ID typed at the terminal.
If ownership evidence is missing/ambiguous, a target drifted, or profiles remain,
stop and ask the administrator to inspect it. Never remove transaction files by
hand. To use profiles again after a successful unbootstrap, repeat the normal
dependency preview and `./lab vm bootstrap` steps above. The local bootstrap
uses the committed Git objects in that clean checkout; it does not need to fetch
from GitHub. The hosted CI signing key remains separate and is not a substitute
for Ariadne's independently approved host-local trust.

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

# Ariadne named-profile runbook

**Current disposition: STOP on Ariadne until the candidate is reviewed and
committed and the host administrator independently approves the development-key
fingerprint.** This is an owner handoff, not evidence that Ariadne was inspected
or accepted by this agent.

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
- The current implementation changes are local and uncommitted. They are not an
  approved Ariadne candidate and must not be installed there. Hosted trust
  availability and hosted qualification remain unconfirmed; no hosted rerun
  has occurred.

## Safe next action

After a reviewed candidate is committed, record its full SHA and ensure the
checkout is clean. Do not run the current uncommitted worktree on Ariadne. First
review and authorize only the declared host dependencies:

```text
./lab vm prepare-dependencies production
git status --short
git rev-parse --verify 'HEAD^{commit}'
```

The dependency command previews missing packages and waits for explicit owner
approval; it does not enroll trust or install the helper. Then start bootstrap:

```text
./lab vm bootstrap
```

On first use, OpenSSL asks for a passphrase twice while it creates the encrypted
local key. The command displays `SHA256:...` and asks for the independently
approved fingerprint. If the administrator has not yet verified that value,
cancel now; after out-of-band approval, rerun with the literal
`--trust-fingerprint SHA256:...`. Do not approve by copying the displayed value
without the separate administrator confirmation. Next type the exact
`BOOTSTRAP PROFILE CONTROL <40-character-SHA>` phrase. `sudo -v` then requests
the administrator password if needed; the command uses fixed noninteractive
root operations after this authorization. OpenSSL may prompt for the key
passphrase when signing the control bundle.

The command verifies and stages the signed artifact before running its signed
bootstrap runner, installs the runtime from the exact Git tree proof, prepares
only profile host prerequisites, enrolls the approved key without replacing
existing trust, and runs the production control installer. It does not touch the
legacy `feat/vm-approach` development VM. It retains root-only staging under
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

For an interrupted bootstrap, preserve the exact error and root staging path.
Only use `./lab vm bootstrap --recover` after confirming that the same clean
candidate SHA and same approved key are still selected; recovery accepts only a
matching signed transaction. For later explicit control-plane updates, use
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

# Ariadne named-profile runbook

**Current disposition: STOP before bootstrap, profile installation or lifecycle
operations.** This is an owner handoff, not evidence that Ariadne was inspected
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
- The signed release bootstrap artifact and an independently authenticated
  administrator key-enrollment source are unavailable in this checkout; the
  queried latest-release endpoint returned 404. The public bootstrap/update
  command is also not wired in this checkout. Do not invent a trust source or
  substitute the low-level installer, mutable checkout code, or a root shell.
- The hosted named-profile KVM lane now stops before candidate/host installation
  unless externally signed control-artifact trust is provisioned. It must not
  generate or enroll a runner-only signing key. No hosted requalification of
  this candidate has occurred.
- The current implementation changes are local and uncommitted. They are not an
  approved Ariadne candidate and must not be installed there.

## Safe next action

Obtain the owner-approved signed bootstrap executable and detached signature,
plus the administrator public-key fingerprint through a separate authenticated
channel. Have an administrator verify the signature and key enrollment against
that independent source. Continue only after a reviewed, committed candidate
provides the documented public bootstrap workflow. Until then, do not run
bootstrap commands, `sudo` against checkout code, package-manager installation
of the helper, or profile lifecycle commands on Ariadne. The separate host
dependency command is not bootstrap: `./lab vm prepare-dependencies production`
previews declared prerequisites and asks before package changes; it does not
enroll trust or install the helper.

The prior `sudo: a password is required` message is not proof that bootstrap is
missing. If the exact helper is already installed, an administrator should
diagnose its narrow noninteractive authorization and owner enrollment without
loosening the policy or exposing credentials. Stop if the protected catalog
cannot be read noninteractively.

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
the angle-bracket placeholder. Run the sequence only after signed bootstrap is
available and administrator-verified, helper authorization succeeds
noninteractively, the candidate is committed/reviewed, and the owner approves the
workspace and lifecycle. The dependency command previews declared prerequisites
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

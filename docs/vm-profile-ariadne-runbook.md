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
- The current implementation changes are local and uncommitted. They are not an
  approved Ariadne candidate and must not be installed there.

## Safe next action

Obtain the owner-approved signed bootstrap executable and detached signature,
plus the administrator public-key fingerprint through a separate authenticated
channel. Have an administrator verify the signature and key enrollment against
that independent source. Continue only after a reviewed, committed candidate
provides the documented public bootstrap workflow. Until then, do not run
bootstrap commands, `sudo` against checkout code, package-manager installation
of the helper, or profile lifecycle commands on Ariadne.

The prior `sudo: a password is required` message is not proof that bootstrap is
missing. If the exact helper is already installed, an administrator should
diagnose its narrow noninteractive authorization and owner enrollment without
loosening the policy or exposing credentials. Stop if the protected catalog
cannot be read noninteractively.

## Profile workflow after the trust and candidate blockers are resolved

Use the reviewed clean checkout and record its full commit SHA before install.
Keep the legacy `feat/vm-approach` development VM untouched. Use an owner-chosen
workspace path and do not enable recursive repository sharing unless explicitly
approved.

```text
./lab vm profiles list
./lab vm --profile ariadne-test-1 install
./lab vm --profile ariadne-test-1 up --dir /owner/approved/workspace
./lab vm --profile ariadne-test-1 verify
./lab vm --profile ariadne-test-1 accept
```

The sequence above is conditional on the signed bootstrap path being available,
the helper request succeeding, a clean reviewed commit, and the owner approving
the workspace and lifecycle. `verify` is read-only and does not grant
acceptance. `accept` asks for an exact typed confirmation bound to the profile
and pinned runtime; it may start, stop and restart that profile, and successful
acceptance leaves it running. If any preflight or verification refuses, stop and
retain the diagnostic; do not switch to `./lab vm system accept` because that
route targets the fixed singleton, not this profile.

After the command-level acceptance, the owner must separately exercise the
requested real provider authentication/model response, ordinary settings,
useful host metrics and TUI behavior. The automated acceptance TUI probe submits
no prompt and makes no model call. Record the exact installed runtime SHA,
private report identifier, final profile state and owner-observed results
without recording credentials, tokens, prompt content or model output. Passing
hosted CI does not replace any of these owner observations.

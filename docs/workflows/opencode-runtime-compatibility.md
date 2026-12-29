# OpenCode runtime compatibility and promotion contract

## Candidate promotion under review

- **Candidate:** `@opencode/cli@2.6.7`; acceptance requires exact output
  `opencode v2.6.7` from the protected guest runtime. This is a proposed
  promotion, not hosted or owner acceptance.
- **Artifact identity:** `lib/vm/opencode-version.py` is the single exact
  version and integrity policy. It pins registry SHA-512 SRI for the npm
  wrapper and both supported Linux x64 package variants; provisioning checks
  registry metadata against those values before installation. CI, compatibility
  probes, readiness and owner acceptance consume the same exact version.
  `/usr/local/bin/opencode` remains root-owned and mode `0755`. The guest launch
  contract checks the exact version and uses that protected executable.
- **Package manager and development tools:** install Ubuntu's unversioned
  `nodejs`, `libnode-dev`, and `build-essential` packages without recommendations;
  leave the existing rootless-Docker prerequisite recommendations unchanged.
  Bootstrap npm from the moving registry `next-10` channel, accepting only a
  stable `10.x.y` release whose Node engine range matches the installed Node
  runtime. Require the canonical npm-registry tarball URL and verify its
  SHA-512 SRI before safe extraction; fail closed without a fallback if any
  check fails. The bundled `npm`, `npx`, and `node-gyp` commands retain global
  installation and native-addon development. This is a moving npm 10 channel,
  not a claim that npm 10 is upstream latest; reassess its major constraint
  when migrating the guest to a newer Ubuntu LTS. No exact npm patch is pinned.
 - **Protected launch:** use the canonical launch assets in
   `lib/vm/parent-session-contract.py`. The TUI client is started with a clean
   environment, fixed `HOME`, `PATH`, `TERM`, global
  `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `OPENCODE_CONFIG`, and
  `OPENCODE_DISABLE_PROJECT_CONFIG=1`. Keep the protected exit-confirm plugin
  and keybind policy intact; do not discover project plugins or config.
 - **Terminal:** require the documented terminal capability; TUI probes must use
   the actual pinned binary and a bounded PTY capture. SSH disconnection must
   not be treated as an OpenCode service or VM shutdown request.
- **State:** keep user data under `/home/mester/.local/share/opencode` and the
   project/workspace under `/home/mester/workspace`; OpenCode owns backend
   service/session state in its protected guest user store. Auth, database/history,
   workspace, and persistent disk behavior must be verified on the same disk.
  - **Updates:** no unattended rolling update. Fresh provisioning installs the
  candidate pin. A fixed, bounded offline adapter now upgrades the managed
  OpenCode package on an existing 2.2.5 disk. It verifies pinned upstream
  artifacts, materializes only enumerated package files without executing npm
  lifecycle code, durably blocks startup before guest mutation, and publishes
  the runtime pin only after package and launcher verification. If interrupted,
  retry the same target; pending source and target runtimes are protected from
  pruning. The local synthetic transition and failure tests are not real-guest
  upgrade evidence. The candidate is not promoted until hosted KVM and owner
  acceptance pass. Data compatibility is forward-only after first launch, so
  there is no binary rollback after the upgraded CLI has been used; do not
  recreate or delete a persistent disk as a workaround.

## Forward compatibility roadmap (not implemented by Phase 1 M2)

Add a non-blocking latest-upstream compatibility lane that reports drift but
does not change production installs. Promote a new version only after a
deliberate review of CLI/auth/config/plugin/terminal changes, artifact identity,
state migration and rollback behavior, the complete local matrix, and hosted
KVM regression. New installations should default to the latest **approved and
tested** version, never an unreviewed rolling upstream version. Keep existing
disks on their current approved runtime until an owner-approved non-destructive
upgrade is explicitly performed.

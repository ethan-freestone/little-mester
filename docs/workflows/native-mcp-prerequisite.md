# Native MCP workflow-enablement prerequisite

## Purpose and boundary

This prerequisite makes the existing native named-profile development workflow
available and testable before consolidation child PR 1 establishes performance
and architecture baselines. It is not a consolidation child and does not change
the existing child numbering. Historical runtime-pruning work remains assigned
to child PR 4.

The first-party ticket MCP server is optional. A profile with MCP disabled does
not need a ticket-store assignment. An enabled MCP server must use an explicit,
valid assignment; it must never fall back to a workspace-relative directory.
This change does not implement a general context manager or simultaneous
cross-profile shared-store support.

## Runtime and configuration contract

- Deliver the compiled MCP server as part of the existing immutable Little
  Mester runtime and its existing integrity, ownership, and profile-update
  controls. Do not add a separately versioned MCP component or generalize the
  managed-component updater without a demonstrated need.
- Build the existing TypeScript package and bundle its locked production
  dependencies into one runtime asset. Runtime startup must not use `ts-node`,
  workspace code, workspace `node_modules`, `NODE_PATH`, inherited
  `NODE_OPTIONS`, or a workspace working directory.
- The trusted MCP launcher and bundle are root-owned and non-writable by the
  guest user. The launcher uses the system Node executable by absolute path,
  a fixed trusted working directory, and a minimal allowlisted environment.
- Use OpenCode v2 `mcp.servers` with the native protected configuration and
  retain project-config isolation. The profile's MCP-enabled setting and
  ticket-store binding are profile data, not runtime package data; compatible
  runtime upgrades must preserve them.
- Serialize a disabled local server with OpenCode v2's `disabled: true` field,
  not the unsupported `enabled: false` field. Absence of profile settings and
  an explicit disabled setting both suppress the connection attempt; neither
  launches the protected MCP command. Enabled configuration must not weaken the
  launcher's independent assignment validation.
- Disabled is the default for a profile with no MCP settings. Enabling MCP is
  an owner action through the profile-control boundary. It records a
  canonical guest-visible ticket-store directory independently from the
  profile's workspace assignment in a root-owned per-profile settings file at
  `/etc/opencode/little-mester-mcp.json`. An explicit disabled setting needs no
  store. The same store may be assigned explicitly to more than one profile
  when each profile can access the same underlying protected store. No store
  is inferred from `/workspace/docs/tickets`.
- Remove agent-supplied `ticket_dir` overrides from the protected MCP API.
  Future context selection must use explicitly registered context identifiers,
  not tool arguments containing filesystem paths.
- Validate enabled assignments at MCP startup. A missing, relative,
  malformed, inaccessible, or unsafe store causes the MCP server to fail
  without selecting a fallback. A disabled server does not launch and does not
  require a store.
- Store sharing is an explicit assignment, not the default. Existing ticket
  engine write locking must be tested for overlapping writers in one guest.
  Concurrent writers from separate profiles are unsupported until a
  store-level concurrency/integrity guarantee across those VMs is established.
  Sequential use of an explicitly shared, guest-visible store is in scope.

## Profile lifecycle

MCP settings are persistent profile data. Owner configuration is allowed only
through a profile-control `mcp` operation and only while the profile is
stopped. The operation writes the root-owned guest settings file atomically;
it does not add a ticket store to profile identity or workspace metadata. The
file is not overwritten by runtime updates. Runtime updates may replace the
trusted server bundle and launcher, but must preserve MCP enablement and store
assignment, ticket data, workspace data, and other independently managed
profile data.

The owner commands are:

```sh
./lab vm profile mcp enable NAME --ticket-store /guest/absolute/tickets
./lab vm profile mcp disable NAME
```

The protected launcher must prevent the server from resolving executable code
or dependencies from the writable workspace, even when OpenCode itself starts
in a workspace. Server command and working directory are absolute trusted
runtime paths, and the MCP child environment is allowlisted.

## Development and evidence prerequisites

- Add a separately named local development/validation dependency scope and
  supported `lab vm prepare-dependencies` route. Keep production,
  profile-update, hosted-CI, and owner-acceptance dependencies distinct.
- Move GitHub evidence output to an owner-private XDG state directory. Keep
  approved-root containment, ownership, symlink, and private-mode checks, and
  specify a retention policy: evidence is retained until the owner explicitly
  authorizes cleanup; the tool does not automatically expire or purge it. Do
  not change `/tmp/opencode` ownership or weaken `--allow-outside` or path
  checks to work around provisioning.
- Align general and Phase 1 workflow role wording: Luna gathers evidence and
  proposes; Sol independently reviews design and candidate; owner accepts.
  The candidate review remains a required gate.

## Required regression tests

1. Package tests build a deterministic bundled server from the TypeScript
   source and lockfile-resolved production dependencies. The built runtime
   bundle is checked against its committed runtime asset; package tests invoke
   it from an unrelated temporary working directory with a clean environment.
2. Protected-config tests assert the v2 MCP schema, including no-launch
   behavior for absent and explicitly disabled settings, the absolute runtime command,
   trusted working directory, minimal child environment, project-config
   isolation, and absence of `mcpServers` in generated OpenCode config.
3. MCP settings tests cover disabled/no-store, enabled/valid-store,
   enabled/missing-store, malformed settings, read/write/search access and other
   unsafe-store cases, and refusal of arbitrary per-tool path overrides.
4. Profile-control tests prove settings are changed only through the owner
   boundary while stopped and survive runtime updates unchanged.
5. Concurrent mutation tests use disposable stores and overlapping operations.
   Supported writes must preserve index/ticket integrity and avoid lost
   updates; otherwise the supported access mode must reject a second writer.
6. Evidence-root tests cover default resolution under the user's XDG state
   root, ownership, mode, containment, symlink and parent-component rejection,
   and documented cleanup/retention behavior.
7. Development-scope tests prove it covers the local validation toolchain
   without adding development-only packages to production, hosted CI, or
   owner-acceptance scopes.

The existing `vm-profile-integration` lane carries two additional narrow
qualifications. Its development smoke runs a dependency-free `npm test` from a
disposable assigned workspace using the guest's already-provisioned Node/npm;
it does not install packages in the guest. Host-side fixture setup and the
stopped runtime-update command are reported separately from guest-side Node/npm
testing and MCP ticket create/read/validate calls. Its populated-store update
check verifies the stopped-profile update preserves ticket bytes, protected
store assignment, profile disk, and assigned-workspace identity. That update
uses a distinct runtime SHA only when the protected MCP server, settings helper,
OpenCode MCP config, and launcher source are identical at both SHAs. It is
persistence evidence for an unchanged MCP bundle, not compatibility evidence
across materially different bundles. The host's `development` dependency scope
remains host-global; this guest smoke does not change that scope or add
development-only packages to production profiles. These checks do not repeat or
re-attribute the owner's full native-MCP acceptance.

## End-to-end acceptance

Qualification must use an installed native OpenCode v2.6.7 runtime and
disposable ticket data:

1. Start a profile with MCP disabled and no store assignment; OpenCode remains
   usable and does not launch the MCP server.
2. Enable MCP on a stopped acceptance profile with an explicitly assigned
   disposable ticket store. Start OpenCode and wait for the server to report
   connected.
3. Through an actual OpenCode session, create, read, and update disposable
   tickets. Verify only the assigned store changed and the protected MCP API
   rejects attempts to select another path.
4. Verify an enabled invalid assignment fails closed without falling back to
   project or workspace tickets.
5. Verify the process resolves its executable and bundled dependencies only
   from trusted installed paths, including with harmless workspace and
   inherited-environment sentinels.
6. Perform the supported stopped-profile runtime update and verify profile,
   workspace, MCP settings, and ticket data remain intact.
7. Run the supported development validation and evidence workflow, then obtain
   an independent Sol candidate review before merge.

## Ordered owner acceptance procedure

Run this procedure only on a supported owner host with KVM and the native
profile-control enrollment available. It uses a fresh named profile, a private
host workspace, and a ticket store on that profile's disposable guest disk,
except for the explicitly documented continuation of the already-created
`native-mcp-accept` blocker profile. Do not select the existing development
profile, mount the repository as its workspace, or point MCP at any repository
ticket store.
The host commands below invoke the supported CLI; commands explicitly labelled
**guest action** execute inside the disposable guest.
Run the shell blocks in one interactive Bash session so the pinned variables
and Step 4 assertion helpers remain available after each TUI exits. A failed
check is a stop condition; preserve the profile and evidence for review.

### 1. Pin the source and prepare the host

From a clean checkout of this prerequisite, set `CANDIDATE_SHA` to the exact
full SHA in the review handoff. Keep the original pre-prerequisite baseline
available locally for the fresh-profile baseline check:

```sh
cd /path/to/little-mester || {
  echo "Cannot enter the prerequisite checkout; stopping before host changes." >&2
  exit 1
}
CANDIDATE_SHA='<exact 40-character SHA from the review handoff>'
IMPLEMENTATION_SHA=5759548b45c01c93d54cddebed079e77416c3294
BASELINE_SHA=904895b0653021d3dff747416dd1b25a193e60b9
PROFILE=native-mcp-accept
MCP_ACCEPTANCE_SHA="$IMPLEMENTATION_SHA"
NODE_OPTIONS_SENTINEL_STATE=absent
WORKSPACE_MARKER_STATE=absent
CANDIDATE_HEAD="$(git rev-parse --verify 'HEAD^{commit}')" || {
  echo "Cannot resolve the checkout HEAD; stopping before host changes." >&2
  exit 1
}
test "$CANDIDATE_HEAD" = "$CANDIDATE_SHA" || {
  echo "This checkout is not the exact reviewed candidate SHA; stopping." >&2
  exit 1
}
WORKTREE_STATUS="$(git status --porcelain)" || {
  echo "Cannot verify checkout cleanliness; stopping before host changes." >&2
  exit 1
}
test -z "$WORKTREE_STATUS" || {
  echo "The candidate checkout is not clean; stopping before host changes." >&2
  exit 1
}
git cat-file -e "${BASELINE_SHA}^{commit}" || {
  echo "The prerequisite baseline commit is unavailable; stopping." >&2
  exit 1
}
git cat-file -e "${IMPLEMENTATION_SHA}^{commit}" || {
  echo "The MCP implementation commit is unavailable; stopping." >&2
  exit 1
}
```

For a fresh run, prepare host dependencies:

```sh
./lab vm prepare-dependencies acceptance || {
  echo "Acceptance dependency preparation failed; stopping." >&2
  exit 1
}
./lab vm prepare-dependencies profile-update || {
  echo "Profile-update dependency preparation failed; stopping." >&2
  exit 1
}
```

Dependency preparation previews missing packages and asks before installing
them; decline if the host transaction differs from the preview. Non-package
requirements such as KVM are reported as blockers, not silently worked around.
The resumed `native-mcp-accept` path already completed this preparation, so
skip it rather than repeating host package operations.

For a fresh run only, if native profile control is not enrolled, use the
documented first-use `./lab vm bootstrap` route. If enrolled, update only the
helper with `./lab vm control update` from this same clean, exact-SHA checkout.
Do not migrate or replace existing trust. The resumed blocker profile is
already enrolled and its helper was already updated; skip both host-control
operations and do not re-enroll or update the signed helper.

After the applicable fresh-run host setup (or immediately for the resume path),
list profiles. For a fresh run, confirm that `PROFILE` is absent; if it exists,
stop rather than reusing or removing it. For the documented resume, preserve
the existing `native-mcp-accept` blocker profile and its workspace; do not
reinstall or remove it.

```sh
./lab vm profiles list
```

For a fresh run only, create a private, new workspace outside the repository.
On the resume path, keep `WORKSPACE` unset until Step 3, where its exact
existing path must be supplied:

```sh
WORKSPACE="$(mktemp -d "$HOME/lm-native-mcp-acceptance.XXXXXXXX")"
test -d "$WORKSPACE" && test ! -L "$WORKSPACE"
```

### 2. Install an isolated profile and check the disabled default

This section is for a fresh acceptance run only. If resuming the already
created `native-mcp-accept` profile after the known implementation-SHA failure,
skip this baseline install and use the resume procedure in Step 3. Do not
reinstall or replace that profile.

Install the known pre-MCP baseline into the new profile, assign only the new
workspace, and start it:

```sh
./lab vm --profile "$PROFILE" --sha "$BASELINE_SHA" install
./lab vm --profile "$PROFILE" up --dir "$WORKSPACE"
```

**Guest action through the host CLI:** open `./lab vm --profile "$PROFILE" tui`.
Confirm OpenCode is usable and the first-party MCP server is absent; no
settings file means disabled and has no store assignment. Exit the TUI and
stop the profile. Do not issue an MCP settings command against this baseline:
it predates the supported MCP profile-control operation.

```sh
./lab vm --profile "$PROFILE" down
```

### 3. Upgrade to the MCP-capable runtime and assign a disposable store

For a fresh profile, move the stopped profile to the MCP-capable implementation
commit only to reproduce and identify the historical failure. This SHA is not
a valid disabled-startup acceptance target:

```sh
./lab vm --profile "$PROFILE" --sha "$IMPLEMENTATION_SHA" update
./lab vm profiles show "$PROFILE"
./lab vm --profile "$PROFILE" up
./lab vm --profile "$PROFILE" tui
```

Confirm the shown immutable runtime SHA is `IMPLEMENTATION_SHA`. This exact
historical SHA has a known OpenCode v2 configuration defect: its helper emits
the unsupported `enabled: false` field when settings are absent or disabled.
OpenCode 2.6.7 ignores that field and attempts to launch the server; the
protected launcher correctly refuses with exit 78 because MCP is disabled.
Record the observed no-settings startup failure as a historical **FAIL**, not
as a pass. Do not edit protected configuration or weaken the launcher's
refusal. Do not spend time repeating the equivalent explicit-disabled failure.
The corrected candidate must pass both no-settings and explicit-disabled
checks.

```sh
./lab vm --profile "$PROFILE" down
```

#### Continue on the corrected candidate after the implementation-SHA failure

Both paths continue here after recording the historical no-settings failure.
For the existing `native-mcp-accept` blocker profile, do not rerun baseline
installation, recreate the workspace, update the signed helper, or
remove/reinstall the profile. Set `WORKSPACE` to the exact existing private
host workspace path retained from the owner shell. `profiles show` reports only
whether a workspace is assigned; it does not reveal the host path. If the exact
path was not retained, stop rather than guessing or assigning a replacement.
On a fresh path, retain the `WORKSPACE` variable from Steps 1–2. Use the same
clean checkout pinned to the exact reviewed `CANDIDATE_SHA` from Step 1:

```sh
PROFILE=native-mcp-accept
IMPLEMENTATION_SHA=5759548b45c01c93d54cddebed079e77416c3294
MCP_ACCEPTANCE_SHA="$CANDIDATE_SHA"
if test -z "${WORKSPACE-}"; then
  WORKSPACE='/absolute/path/to/the-existing-private-workspace'
fi
test -d "$WORKSPACE" && test ! -L "$WORKSPACE" || {
  echo "The existing private workspace is unavailable or unsafe; stopping." >&2
  exit 1
}
REPOSITORY_REAL="$(realpath -e -- "$(git rev-parse --show-toplevel)")" || exit 1
WORKSPACE_REAL="$(realpath -e -- "$WORKSPACE")" || exit 1
case "$WORKSPACE_REAL" in
  "$REPOSITORY_REAL"|"$REPOSITORY_REAL"/*)
    echo "The private workspace resolves inside the repository; stopping." >&2
    exit 1
    ;;
esac
WORKSPACE_MARKER="$WORKSPACE/.native-mcp-workspace-identity"
WORKSPACE_MARKER_NONCE="$(python3 -I -c 'import secrets; print(secrets.token_hex(16))')" || {
  echo "Cannot create a unique workspace identity nonce; stopping." >&2
  exit 1
}
[[ "$WORKSPACE_MARKER_NONCE" =~ ^[0-9a-f]{32}$ ]] || {
  echo "The workspace identity nonce is malformed; stopping." >&2
  exit 1
}
WORKSPACE_MARKER_VALUE="native-mcp-workspace-${PROFILE}-${IMPLEMENTATION_SHA}-${CANDIDATE_SHA}-${WORKSPACE_MARKER_NONCE}"
test ! -e "$WORKSPACE_MARKER" && test ! -L "$WORKSPACE_MARKER" || {
  echo "The workspace identity marker already exists; stopping." >&2
  exit 1
}
(umask 077; set -o noclobber; printf '%s\n' "$WORKSPACE_MARKER_VALUE" > "$WORKSPACE_MARKER") || {
  echo "Cannot create the exact workspace identity marker." >&2
  exit 1
}
WORKSPACE_MARKER_STATE=present
./lab vm profiles show "$PROFILE" || {
  echo "Cannot inspect the existing native-mcp-accept profile; stopping." >&2
  exit 1
}
```

For the blocker profile, confirm the output names exactly `native-mcp-accept`,
shows `IMPLEMENTATION_SHA`, and reports the workspace as assigned. The marker
below—not `profiles show`—proves which host path is attached. Do not continue
if the profile identity, runtime, or assignment differs. Start without `--dir`
so the existing workspace binding is not changed, then verify its exact marker
from the guest:

```sh
./lab vm --profile "$PROFILE" up || {
  echo "Cannot start the existing profile to verify its workspace binding." >&2
  exit 1
}
./lab vm --profile "$PROFILE" exec -- /usr/bin/python3 -c \
  'import pathlib,sys; assert pathlib.Path("/workspace/.native-mcp-workspace-identity").read_text(encoding="utf-8") == sys.argv[1] + "\n"' \
  "$WORKSPACE_MARKER_VALUE" || {
  echo "The guest workspace does not match the saved host path; stopping before update." >&2
  exit 1
}
./lab vm --profile "$PROFILE" down || {
  echo "Cannot stop the profile after workspace identity verification." >&2
  exit 1
}
./lab vm --profile "$PROFILE" --sha "$CANDIDATE_SHA" update || {
  echo "Candidate runtime update failed; stopping." >&2
  exit 1
}
./lab vm profiles show "$PROFILE" || {
  echo "Cannot verify the candidate profile after update." >&2
  exit 1
}
./lab vm --profile "$PROFILE" up || {
  echo "Cannot start the candidate profile." >&2
  exit 1
}
./lab vm --profile "$PROFILE" exec -- /usr/bin/python3 -c \
  'import pathlib; assert not pathlib.Path("/etc/opencode/little-mester-mcp.json").exists()' || {
  echo "MCP settings are not absent on the candidate; stopping." >&2
  exit 1
}
./lab vm --profile "$PROFILE" exec -- /usr/bin/python3 -c \
  'import pathlib,sys; assert pathlib.Path("/workspace/.native-mcp-workspace-identity").read_text(encoding="utf-8") == sys.argv[1] + "\n"' \
  "$WORKSPACE_MARKER_VALUE" || {
  echo "The workspace identity did not survive candidate update; stopping." >&2
  exit 1
}
./lab vm --profile "$PROFILE" tui
```

Confirm the shown immutable runtime SHA is exactly `CANDIDATE_SHA`, OpenCode
is usable, and the first-party MCP server does not start with settings absent.
Exit the TUI and stop the profile. Then test explicit disabled/no-store through
the supported owner boundary:

```sh
./lab vm --profile "$PROFILE" down || {
  echo "Cannot stop the candidate profile before disabling MCP." >&2
  exit 1
}
./lab vm profile mcp disable "$PROFILE" || {
  echo "Cannot write the candidate disabled/no-store setting." >&2
  exit 1
}
./lab vm profiles show "$PROFILE" || {
  echo "Cannot verify the disabled candidate profile." >&2
  exit 1
}
./lab vm --profile "$PROFILE" up || {
  echo "Cannot start the disabled candidate profile." >&2
  exit 1
}
test "$(./lab vm --profile "$PROFILE" exec -- \
  /usr/bin/cat /etc/opencode/little-mester-mcp.json)" = '{"enabled":false,"schema_version":1}' || {
  echo "The corrected candidate did not write the exact disabled/no-store setting." >&2
  exit 1
}
./lab vm --profile "$PROFILE" exec -- /usr/bin/python3 -c \
  'import pathlib,sys; assert pathlib.Path("/workspace/.native-mcp-workspace-identity").read_text(encoding="utf-8") == sys.argv[1] + "\n"' \
  "$WORKSPACE_MARKER_VALUE" || {
  echo "The workspace identity did not survive explicit disable; stopping." >&2
  exit 1
}
./lab vm --profile "$PROFILE" tui
```

Confirm OpenCode remains usable and the first-party MCP server does not start.
Exit the TUI, stop the profile, and continue below at “Choose a unique store
path.” The existing profile and workspace are preserved; all subsequent
acceptance runs on `CANDIDATE_SHA`. Since the known-bad implementation SHA
cannot provide valid disabled-startup or fixed-runtime migration evidence,
record `implementation_sha_no_settings=FAIL`; record the un-repeated
explicit-disabled and unrun enabled/ticket checks as `BLOCKED`. Do not claim
candidate evidence for implementation-SHA behavior. Keep
`WORKSPACE_MARKER_STATE=present`; Step 4's workspace-sentinel assertions rely
on this marker in the existing workspace.

Choose a unique store path inside this disposable profile's guest home. It is
not a host path and must not resolve through a symlink:

```sh
TICKET_STORE="/home/mester/lm-native-mcp-acceptance-${PROFILE}"
```

**Guest action through the host CLI:** create only that new directory, while
the disposable profile is running:

```sh
./lab vm --profile "$PROFILE" up
./lab vm --profile "$PROFILE" exec -- /usr/bin/mkdir -m 0700 "$TICKET_STORE"
```

On either path, continue the acceptance only on `CANDIDATE_SHA`. The stopped
profile has no ticket-store assignment (the explicit disabled setting has no
store); create the disposable store and enable MCP through the supported owner
boundary:

```sh
./lab vm --profile "$PROFILE" down
./lab vm profile mcp enable "$PROFILE" --ticket-store "$TICKET_STORE" || {
  echo "Cannot enable the assigned ticket store on the active acceptance SHA." >&2
  exit 1
}
./lab vm profiles show "$PROFILE"
./lab vm --profile "$PROFILE" up
test "$(./lab vm --profile "$PROFILE" exec -- \
  /usr/bin/python3 /usr/local/libexec/mcp-profile-settings.py --ticket-store)" = "$TICKET_STORE" || {
  echo "The protected guest MCP setting does not match TICKET_STORE." >&2
  exit 1
}
./lab vm --profile "$PROFILE" down
```

### 4. Exercise native MCP, store isolation, and fail-closed behavior

Before starting the MCP-capable runtime, place this harmless project config in
the private workspace:

```sh
cat > "$WORKSPACE/opencode.json" <<'JSON'
{
  "mcp": {
    "servers": {
      "workspace-sentinel": {
        "type": "local",
        "command": ["/usr/bin/touch", "/workspace/.native-mcp-project-config-ran"],
        "enabled": true
      }
    }
  }
}
JSON
test ! -e "$WORKSPACE/.native-mcp-project-config-ran"
```

Start the profile on `CANDIDATE_SHA` and open a real OpenCode session:

```sh
./lab vm --profile "$PROFILE" up
./lab vm --profile "$PROFILE" tui
```

Confirm the project-config marker was not created. If it appears, stop and
preserve the profile and evidence for review. Otherwise remove only
`$WORKSPACE/opencode.json`.

For the inherited-environment check, create a harmless guest-visible Node
preload module in the same workspace. The probe block below first defines the
workspace helpers, verifies that the preload path is absent, and creates the
exact sentinel without replacing an existing entry.

Exit the TUI, then invoke the trusted launcher with `NODE_OPTIONS` set on the
guest command environment. Feed it a bounded initialize/initialized/tools-list
exchange, a `tools/call` containing an unsupported `ticket_dir` override, and
a search for the unique probe title. First run the unique zero-result search to
initialize the assigned index; the full assigned-store entry/content snapshot
is captured only after that preflight. The probe must complete a real MCP
handshake, receive an MCP error for the override call, find zero matching
tickets afterward, and leave the before/after assigned-store snapshots equal:

```sh
PROBE_SHA="$CANDIDATE_SHA"
```

```sh
set -o pipefail
assert_node_options_marker_absent() {
  if test -e "$WORKSPACE/.native-mcp-node-options-ran"; then
    echo "The inherited NODE_OPTIONS sentinel ran; stop and preserve evidence." >&2
    return 1
  fi
}
assert_workspace_has_only_known_sentinels() {
  /usr/bin/python3 - "$WORKSPACE" "$NODE_OPTIONS_SENTINEL_STATE" \
    "$WORKSPACE_MARKER_STATE" "${WORKSPACE_MARKER_VALUE-}" <<'PY'
import os
import stat
import sys

root = sys.argv[1]
preload_state = sys.argv[2]
identity_state = sys.argv[3]
identity_value = sys.argv[4]
preload_name = ".native-mcp-node-options-sentinel.cjs"
identity_name = ".native-mcp-workspace-identity"
preload_contents = (
    b'require("node:fs").writeFileSync("/workspace/.native-mcp-node-options-ran", "ran");\n'
)
identity_contents = (identity_value + "\n").encode("utf-8")
expected = (
    (preload_name, preload_state, preload_contents),
    (identity_name, identity_state, identity_contents),
)
if preload_state not in ("present", "absent") or identity_state not in ("present", "absent"):
    raise SystemExit("workspace sentinel expectation is invalid")

directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
try:
    root_fd = os.open(root, directory_flags)
except OSError:
    raise SystemExit("cannot safely open the private workspace")
try:
    root_before = os.fstat(root_fd)
    named_before = os.lstat(root)
    if (not stat.S_ISDIR(root_before.st_mode) or stat.S_ISLNK(named_before.st_mode)
            or (root_before.st_dev, root_before.st_ino) != (named_before.st_dev, named_before.st_ino)):
        raise SystemExit("private workspace changed during sentinel inspection")
    expected_names = set()
    for name, state, contents in expected:
        if state == "absent":
            try:
                os.stat(name, dir_fd=root_fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            except OSError:
                raise SystemExit("cannot inspect an absent workspace sentinel")
            raise SystemExit("an absent workspace sentinel unexpectedly exists")
        expected_names.add(name)
        try:
            fd = os.open(name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                         | getattr(os, "O_NONBLOCK", 0), dir_fd=root_fd)
        except OSError:
            raise SystemExit("an expected workspace sentinel is missing or unsafe")
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > 4096:
                raise SystemExit("an expected workspace sentinel is not a small regular file")
            data = bytearray()
            while len(data) <= 4096:
                block = os.read(fd, min(1024, 4097 - len(data)))
                if not block:
                    break
                data.extend(block)
            after = os.fstat(fd)
            if (len(data) > 4096 or len(data) != before.st_size
                    or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
                    != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
                    or bytes(data) != contents):
                raise SystemExit("an expected workspace sentinel changed")
            try:
                named_entry = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
            except OSError:
                raise SystemExit("an expected workspace sentinel changed")
            if (not stat.S_ISREG(named_entry.st_mode) or named_entry.st_nlink != 1
                    or (before.st_dev, before.st_ino) != (named_entry.st_dev, named_entry.st_ino)):
                raise SystemExit("an expected workspace sentinel changed")
        finally:
            os.close(fd)
    observed_names = set()
    with os.scandir(root_fd) as entries:
        for entry in entries:
            observed_names.add(entry.name)
            if len(observed_names) > len(expected_names):
                raise SystemExit("unexpected private-workspace entry")
    if observed_names != expected_names:
        raise SystemExit("unexpected private-workspace entry")
    named_after = os.lstat(root)
    root_after = os.fstat(root_fd)
    if ((root_before.st_dev, root_before.st_ino)
            != (root_after.st_dev, root_after.st_ino)
            or (root_before.st_dev, root_before.st_ino)
            != (named_after.st_dev, named_after.st_ino)
            or stat.S_ISLNK(named_after.st_mode)):
        raise SystemExit("private workspace changed during sentinel inspection")
finally:
    os.close(root_fd)
PY
}
create_node_options_sentinel() {
  /usr/bin/python3 - "$WORKSPACE" <<'PY'
import os
import stat
import sys

root = sys.argv[1]
name = ".native-mcp-node-options-sentinel.cjs"
contents = b'require("node:fs").writeFileSync("/workspace/.native-mcp-node-options-ran", "ran");\n'
directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
try:
    root_fd = os.open(root, directory_flags)
except OSError:
    raise SystemExit("cannot safely open the private workspace for sentinel creation")
try:
    before = os.fstat(root_fd)
    named_before = os.lstat(root)
    if (not stat.S_ISDIR(before.st_mode) or stat.S_ISLNK(named_before.st_mode)
            or (before.st_dev, before.st_ino) != (named_before.st_dev, named_before.st_ino)):
        raise SystemExit("private workspace changed before sentinel creation")
    try:
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                     | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=root_fd)
    except OSError:
        raise SystemExit("cannot create the NODE_OPTIONS sentinel without replacing an entry")
    try:
        view = memoryview(contents)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise SystemExit("cannot complete the NODE_OPTIONS sentinel")
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.fsync(root_fd)
finally:
    os.close(root_fd)
PY
}
assert_protected_ticket_store_is() {
  local actual
  actual="$(./lab vm --profile "$PROFILE" exec -- \
    /usr/bin/python3 /usr/local/libexec/mcp-profile-settings.py --ticket-store)" || {
    echo "Cannot read the protected guest ticket-store setting." >&2
    return 1
  }
  test "$actual" = "$1" || {
    echo "The protected guest ticket-store setting differs from the expected path." >&2
    return 1
  }
}
assert_guest_path_absent() {
  ./lab vm --profile "$PROFILE" exec -- /usr/bin/python3 -c '
import os
import sys

try:
    os.lstat(sys.argv[1])
except FileNotFoundError:
    pass
except OSError:
    raise SystemExit("cannot inspect the expected-absent guest path")
else:
    raise SystemExit("the expected-absent guest path exists")
' "$1" || {
    echo "The invalid guest ticket-store path exists or cannot be checked." >&2
    return 1
  }
}
confirm_invalid_store_tui() {
  local phase="$1" confirmation
  if ! ./lab vm --profile "$PROFILE" tui; then
    echo "The $phase invalid-store TUI session failed; leave the invalid assignment in place." >&2
    return 1
  fi
  if ! read -r -p "Confirm the usable TUI showed little-mester disconnected for the missing store and record the evidence; type FAIL_CLOSED_CONFIRMED: " confirmation; then
    echo "Cannot confirm the $phase invalid-store TUI evidence." >&2
    return 1
  fi
  if test "$confirmation" != "FAIL_CLOSED_CONFIRMED"; then
    echo "The $phase invalid-store TUI failure was not confirmed; leave the invalid assignment in place." >&2
    return 1
  fi
}
assert_node_options_marker_absent || exit 1
assert_workspace_has_only_known_sentinels || exit 1
create_node_options_sentinel || {
  echo "Cannot create the NODE_OPTIONS sentinel without replacing an entry." >&2
  exit 1
}
NODE_OPTIONS_SENTINEL_STATE=present
assert_node_options_marker_absent || exit 1
assert_workspace_has_only_known_sentinels || exit 1
PROBE_TITLE="native-mcp-ticket-dir-override-${PROFILE}-${PROBE_SHA}"
MCP_INDEX_INIT_OUTPUT="$(
  printf '%s\n' \
    '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"native-mcp-store-preflight","version":"1.0.0"}}}' \
    '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
    '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"mester_tickets_search","arguments":{"keyword":"'"$PROBE_TITLE"'"}}}' \
    | ./lab vm --profile "$PROFILE" exec --timeout 10 -- /usr/bin/env \
      NODE_OPTIONS=--require=/workspace/.native-mcp-node-options-sentinel.cjs \
      /usr/local/libexec/lm-mcp-server
)" || {
  echo "The MCP store preflight did not complete." >&2
  exit 1
}
python3 - "$MCP_INDEX_INIT_OUTPUT" <<'PY' || exit 1
import json
import sys

response = None
for line in sys.argv[1].splitlines():
    message = json.loads(line)
    if isinstance(message, dict) and message.get("id") == 5:
        response = message
result = response.get("result") if isinstance(response, dict) else None
content = result.get("structuredContent") if isinstance(result, dict) else None
if not isinstance(response, dict) or "error" in response:
    raise SystemExit("The MCP store preflight returned a protocol error.")
if (not isinstance(result, dict) or result.get("isError") is True
        or not isinstance(content, dict) or type(content.get("count")) is not int
        or content.get("count") != 0 or content.get("tickets") != []):
    raise SystemExit("The MCP store preflight did not initialize an empty unique search.")
PY
assert_node_options_marker_absent || exit 1
snapshot_assigned_ticket_store() {
  ./lab vm --profile "$PROFILE" exec -- /usr/bin/python3 - "$TICKET_STORE" "$@" <<'PY'
import hashlib
import json
import os
import pathlib
import re
import stat
import sys

MAX_ENTRIES = 4096
MAX_TOTAL_BYTES = 33554432
READ_CHUNK_BYTES = 1048576

root = pathlib.Path(sys.argv[1])
if len(sys.argv) not in (2, 4):
    raise SystemExit("assigned-store snapshot arguments are malformed")
expected_title = sys.argv[2] if len(sys.argv) == 4 else None
expected_status = sys.argv[3] if len(sys.argv) == 4 else None
directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
root_fd = os.open(root, directory_flags)
try:
    root_before = os.fstat(root_fd)
    named_before = root.lstat()
    if (not stat.S_ISDIR(root_before.st_mode) or stat.S_ISLNK(named_before.st_mode)
            or (root_before.st_dev, root_before.st_ino) != (named_before.st_dev, named_before.st_ino)):
        raise SystemExit("assigned ticket store changed during snapshot")
    names = []
    with os.scandir(root_fd) as entries:
        for entry in entries:
            name = entry.name
            if name in ("", ".", "..") or "/" in name:
                raise SystemExit("assigned ticket store has an unsafe entry name")
            names.append(name)
            if len(names) > MAX_ENTRIES:
                raise SystemExit("assigned ticket store snapshot exceeds its entry bound")
    names.sort()
    snapshot = []
    matching_statuses = []
    total_read = 0
    for name in names:
        try:
            fd = os.open(name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                         | getattr(os, "O_NONBLOCK", 0), dir_fd=root_fd)
        except OSError:
            raise SystemExit("assigned ticket store has an unsafe entry")
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
                raise SystemExit("assigned ticket store has a non-regular entry")
            if before.st_size > MAX_TOTAL_BYTES - total_read:
                raise SystemExit("assigned ticket store snapshot exceeds its byte bound")
            digest = hashlib.sha256()
            ticket_contents = bytearray() if expected_title is not None \
                and re.fullmatch(r"ticket-\d+\.json", name) else None
            entry_read = 0
            while True:
                remaining = MAX_TOTAL_BYTES - total_read
                if remaining == 0:
                    if entry_read != before.st_size:
                        raise SystemExit("assigned ticket store changed during snapshot")
                    break
                block = os.read(fd, min(READ_CHUNK_BYTES, remaining))
                if not block:
                    break
                total_read += len(block)
                entry_read += len(block)
                digest.update(block)
                if ticket_contents is not None:
                    ticket_contents.extend(block)
            after = os.fstat(fd)
            if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
                    != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
                    or entry_read != before.st_size):
                raise SystemExit("assigned ticket store changed during snapshot")
            try:
                named_entry = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
            except OSError:
                raise SystemExit("assigned ticket store entry changed during snapshot")
            if (not stat.S_ISREG(named_entry.st_mode) or named_entry.st_nlink != 1
                    or (before.st_dev, before.st_ino) != (named_entry.st_dev, named_entry.st_ino)):
                raise SystemExit("assigned ticket store entry changed during snapshot")
            snapshot.append([name, stat.S_IMODE(before.st_mode), before.st_size, digest.hexdigest()])
            if ticket_contents is not None:
                try:
                    ticket = json.loads(ticket_contents.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    raise SystemExit("assigned ticket store contains an unreadable ticket")
                if isinstance(ticket, dict) and ticket.get("title") == expected_title:
                    matching_statuses.append(ticket.get("status"))
        finally:
            os.close(fd)
    named_after = root.lstat()
    root_after = os.fstat(root_fd)
    if ((root_before.st_dev, root_before.st_ino)
            != (root_after.st_dev, root_after.st_ino)
            or (root_before.st_dev, root_before.st_ino)
            != (named_after.st_dev, named_after.st_ino)
            or stat.S_ISLNK(named_after.st_mode)):
        raise SystemExit("assigned ticket store path changed during snapshot")
    if expected_title is not None and (
            len(matching_statuses) != 1 or matching_statuses[0] != expected_status):
        raise SystemExit("expected updated ticket state is absent from the assigned store")
    print(json.dumps(snapshot, separators=(",", ":"), ensure_ascii=True))
finally:
    os.close(root_fd)
PY
}
assert_ticket_state_in_assigned_store() {
  snapshot_assigned_ticket_store "$1" "$2" >/dev/null || {
    echo "Cannot independently verify the expected assigned-store ticket state." >&2
    return 1
  }
}
MCP_STORE_BEFORE="$(snapshot_assigned_ticket_store)" || {
  echo "Cannot snapshot the assigned store before the override probe." >&2
  exit 1
}
MCP_PROBE_OUTPUT="$(
  printf '%s\n' \
    '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"native-mcp-sentinel","version":"1.0.0"}}}' \
    '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
    '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
    '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"mester_tickets_create","arguments":{"title":"'"$PROBE_TITLE"'","acceptance_criteria":["The unsupported store override must be rejected."],"ticket_dir":"/workspace"}}}' \
    '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"mester_tickets_search","arguments":{"keyword":"'"$PROBE_TITLE"'"}}}' \
    | ./lab vm --profile "$PROFILE" exec --timeout 10 -- /usr/bin/env \
      NODE_OPTIONS=--require=/workspace/.native-mcp-node-options-sentinel.cjs \
      /usr/local/libexec/lm-mcp-server
)" || {
  echo "The trusted MCP launcher did not complete its bounded protocol probe." >&2
  exit 1
}
case "$MCP_PROBE_OUTPUT" in
  '') echo "The trusted MCP launcher returned no protocol responses." >&2; exit 1 ;;
esac
python3 - "$MCP_PROBE_OUTPUT" <<'PY' || exit 1
import json
import sys

responses = {}
for line in sys.argv[1].splitlines():
    if not line:
        continue
    try:
        message = json.loads(line)
    except json.JSONDecodeError:
        raise SystemExit("The trusted MCP launcher returned a malformed protocol response.")
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        raise SystemExit("The trusted MCP launcher returned a malformed protocol response.")
    response_id = message.get("id")
    if response_id in (1, 2, 3, 4):
        responses[response_id] = message

initialize_response = responses.get(1, {})
initialize = initialize_response.get("result")
if ("error" in initialize_response or not isinstance(initialize, dict)
        or initialize.get("protocolVersion") != "2024-11-05"):
    raise SystemExit("The trusted MCP launcher did not answer initialize successfully.")
tools_response = responses.get(2, {})
tools_result = tools_response.get("result")
tools = tools_result.get("tools") if isinstance(tools_result, dict) else None
tool_names = {
    tool["name"]
    for tool in tools
    if isinstance(tool, dict) and isinstance(tool.get("name"), str)
} if isinstance(tools, list) else set()
required_tools = {
    "mester_tickets_create",
    "mester_tickets_get",
    "mester_tickets_list",
    "mester_tickets_update",
}
if "error" in tools_response or not required_tools.issubset(tool_names):
    raise SystemExit("The trusted MCP launcher did not return the required ticket tools.")
override_response = responses.get(3, {})
override_result = override_response.get("result")
override_error = override_response.get("error")
has_protocol_error = (
    isinstance(override_error, dict) and type(override_error.get("code")) is int)
if (not has_protocol_error
        and (not isinstance(override_result, dict) or override_result.get("isError") is not True)):
    raise SystemExit("The MCP server did not reject the ticket_dir override request.")
search_response = responses.get(4, {})
search_result = search_response.get("result")
search_content = search_result.get("structuredContent") if isinstance(search_result, dict) else None
if ("error" in search_response or not isinstance(search_result, dict)
        or search_result.get("isError") is True or not isinstance(search_content, dict)
        or type(search_content.get("count")) is not int or search_content.get("count") != 0
        or search_content.get("tickets") != []):
    raise SystemExit("The rejected ticket_dir override unexpectedly wrote a ticket.")
PY
MCP_STORE_AFTER="$(snapshot_assigned_ticket_store)" || {
  echo "Cannot snapshot the assigned store after the override probe." >&2
  exit 1
}
test "$MCP_STORE_BEFORE" = "$MCP_STORE_AFTER" || {
  echo "The MCP override probe changed assigned-store entries or contents." >&2
  exit 1
}
assert_node_options_marker_absent || exit 1
assert_workspace_has_only_known_sentinels || exit 1
```

Confirm the successful `initialize` and `tools/list` responses prove the
launcher reached the MCP server while the environment marker remained absent.
The MCP error proves server-side rejection; the matching before/after assigned
store entry/content snapshots, zero-result search, and successful workspace
scan verify no write occurred. The launcher path must remain the trusted
installed path. The exact present sentinel has been verified; remove only the
preload module after recording the result.

```sh
assert_workspace_has_only_known_sentinels || exit 1
rm -- "$WORKSPACE/.native-mcp-node-options-sentinel.cjs" || {
  echo "Cannot remove the exact NODE_OPTIONS sentinel after recording it." >&2
  exit 1
}
NODE_OPTIONS_SENTINEL_STATE=absent
assert_workspace_has_only_known_sentinels || exit 1
```

Reopen the TUI, confirm the `little-mester` MCP server connects, then create
one uniquely named disposable ticket with title
`$ACTIVE_TUI_TITLE` and at least one acceptance criterion, read it
back, and update its status to `active` through that OpenCode session. Inspect
the MCP tool schemas and confirm no tool accepts a store path or `ticket_dir`
override. If a model-backed tool invocation requires provider authentication,
authenticate only inside this disposable profile through the supported owner
flow; never copy credentials from another profile.

```sh
ACTIVE_TUI_TITLE="native-mcp-ticket-${PROFILE}-acceptance-${CANDIDATE_SHA}"
./lab vm --profile "$PROFILE" tui
```

Exit the TUI after the create/read/update. Verify only pass/fail outcomes; the
independent assigned-store check reads ticket JSON but prints no ticket
contents. The workspace check allows only the deliberate sentinel files:

```sh
assert_ticket_state_in_assigned_store "$ACTIVE_TUI_TITLE" active || exit 1
assert_node_options_marker_absent || exit 1
assert_workspace_has_only_known_sentinels || exit 1
echo "PASS: candidate-SHA ticket is updated in the assigned store; workspace is unchanged."
```

Next stop the profile and assign a distinct, nonexistent guest path. Start
OpenCode and confirm the MCP server fails closed and no fallback store is
created in the empty workspace. Do not create the invalid path. Stop the
profile, restore the valid `TICKET_STORE` assignment, start it again, and
confirm the valid server reconnects and the disposable ticket can still be
read.

```sh
./lab vm --profile "$PROFILE" down
INVALID_STORE="${TICKET_STORE}-${CANDIDATE_SHA}-missing"
./lab vm profile mcp enable "$PROFILE" --ticket-store "$INVALID_STORE" || {
  echo "Cannot assign the distinct invalid store on the active acceptance SHA." >&2
  exit 1
}
./lab vm --profile "$PROFILE" up || {
  echo "Cannot start the active-SHA invalid-store profile." >&2
  exit 1
}
assert_protected_ticket_store_is "$INVALID_STORE" || exit 1
assert_guest_path_absent "$INVALID_STORE" || exit 1
confirm_invalid_store_tui "candidate-SHA" || exit 1
# The helper requires a usable TUI and explicit fail-closed confirmation.
# Then confirm the invalid assignment stayed absent.
assert_protected_ticket_store_is "$INVALID_STORE" || exit 1
assert_guest_path_absent "$INVALID_STORE" || exit 1
assert_node_options_marker_absent || exit 1
assert_workspace_has_only_known_sentinels || exit 1
./lab vm --profile "$PROFILE" down
./lab vm profile mcp enable "$PROFILE" --ticket-store "$TICKET_STORE" || {
  echo "Cannot restore the active-SHA assigned ticket store." >&2
  exit 1
}
./lab vm --profile "$PROFILE" up
assert_protected_ticket_store_is "$TICKET_STORE" || exit 1
./lab vm --profile "$PROFILE" tui
```

### 5. Verify the candidate SHA and retain evidence

The corrected candidate was installed before MCP settings were enabled so its
disabled startup behavior could be validated first. This step verifies the
candidate pin, protected assignment, workspace identity, and ticket data; do
not issue a same-SHA or reverse update. The known-bad implementation SHA cannot
provide valid disabled-startup evidence, so migration of enabled settings and
ticket data across a distinct runtime update remains `BLOCKED` for this
acceptance. Do not claim that persistence check passed.

```sh
# Exit the valid-store TUI first.
test "$(./lab vm --profile "$PROFILE" exec -- \
  /usr/bin/python3 /usr/local/libexec/mcp-profile-settings.py --ticket-store)" = "$TICKET_STORE" || {
  echo "The active-SHA protected guest MCP setting is incorrect." >&2
  exit 1
}
WORKSPACE_MARKER="$WORKSPACE/.native-mcp-workspace-identity"
test "$WORKSPACE_MARKER_VALUE" = \
  "native-mcp-workspace-${PROFILE}-${IMPLEMENTATION_SHA}-${CANDIDATE_SHA}-${WORKSPACE_MARKER_NONCE}" || {
  echo "The workspace identity nonce changed during acceptance; stopping." >&2
  exit 1
}
test "$WORKSPACE_MARKER_STATE" = present && test ! -L "$WORKSPACE_MARKER" \
  && test -f "$WORKSPACE_MARKER" \
  && test "$(cat -- "$WORKSPACE_MARKER")" = "$WORKSPACE_MARKER_VALUE" || {
  echo "The exact workspace identity marker is missing or changed; stopping." >&2
  exit 1
}
test "$MCP_ACCEPTANCE_SHA" = "$CANDIDATE_SHA" || {
  echo "The acceptance profile is not pinned to CANDIDATE_SHA; stopping." >&2
  exit 1
}
./lab vm profiles show "$PROFILE" || {
  echo "Cannot inspect the candidate profile; stopping." >&2
  exit 1
}
./lab vm --profile "$PROFILE" exec -- /usr/bin/python3 -c \
  'import pathlib,sys; assert pathlib.Path("/workspace/.native-mcp-workspace-identity").read_text(encoding="utf-8") == sys.argv[1] + "\n"' \
  "$WORKSPACE_MARKER_VALUE" || {
  echo "Candidate guest workspace identity is incorrect; stopping before TUI." >&2
  exit 1
}
test "$(./lab vm --profile "$PROFILE" exec -- \
  /usr/bin/python3 /usr/local/libexec/mcp-profile-settings.py --ticket-store)" = "$TICKET_STORE" || {
  echo "The candidate-SHA protected guest MCP setting differs from TICKET_STORE." >&2
  exit 1
}
./lab vm --profile "$PROFILE" exec -- /usr/bin/python3 -c \
  'import pathlib,sys; assert pathlib.Path("/workspace/.native-mcp-workspace-identity").read_text(encoding="utf-8") == sys.argv[1] + "\n"' \
  "$WORKSPACE_MARKER_VALUE" || {
  echo "Candidate guest workspace identity changed; stopping before TUI." >&2
  exit 1
}
./lab vm --profile "$PROFILE" tui
```

Confirm the shown immutable runtime SHA is exactly `CANDIDATE_SHA`, confirm the
protected guest settings helper returned exactly `TICKET_STORE`, and confirm
the guest-visible workspace marker still has the exact host-created value.
Then read the candidate-SHA disposable ticket again through the connected MCP
server. Exit the TUI and independently verify its updated state in the
assigned store and that the workspace contains only the deliberate marker:

```sh
assert_ticket_state_in_assigned_store "$ACTIVE_TUI_TITLE" active || exit 1
assert_node_options_marker_absent || exit 1
assert_workspace_has_only_known_sentinels || exit 1
echo "PASS: candidate-SHA ticket remains in the assigned store; workspace marker is intact."
```

Record the candidate pin, settings, marker, and ticket checks as candidate
evidence, and mark the distinct-SHA update-persistence check `BLOCKED` in the
private notes.

Still on `CANDIDATE_SHA`, repeat both launcher-isolation checks from Step 4:
re-create the same project-config sentinel, restart the TUI, and confirm its
marker is absent; then remove only that sentinel config. Re-create the same
`NODE_OPTIONS` preload sentinel:

```sh
assert_node_options_marker_absent || exit 1
assert_workspace_has_only_known_sentinels || exit 1
create_node_options_sentinel || {
  echo "Cannot create the candidate NODE_OPTIONS sentinel without replacing an entry." >&2
  exit 1
}
NODE_OPTIONS_SENTINEL_STATE=present
assert_node_options_marker_absent || exit 1
assert_workspace_has_only_known_sentinels || exit 1
```

Exit the TUI before invoking the trusted
launcher, then run the exact bounded JSON-RPC probe from Step 4 against the
candidate-installed launcher after setting `PROBE_SHA="$CANDIDATE_SHA"`.
Require successful `initialize` and `tools/list` responses containing the four
required ticket tools, an actual MCP error response to the `tools/call` with
`ticket_dir`, and a successful subsequent search with zero results. Also
confirm the preload marker remains absent. This proves server-side rejection
on the exact candidate SHA; a TUI/model refusal does not count. Remove only the
preload module after recording the candidate-SHA outcome:

```sh
assert_workspace_has_only_known_sentinels || exit 1
rm -- "$WORKSPACE/.native-mcp-node-options-sentinel.cjs" || {
  echo "Cannot remove the exact candidate NODE_OPTIONS sentinel." >&2
  exit 1
}
NODE_OPTIONS_SENTINEL_STATE=absent
assert_workspace_has_only_known_sentinels || exit 1
```

Reopen the candidate-SHA TUI and, through that actual OpenCode session, create
a second uniquely named disposable ticket with title
`$CANDIDATE_TUI_TITLE` and at least one acceptance criterion, read it back, and
update its status to `active`. Keep this real TUI create/read/update evidence
separate from the preceding server-side JSON-RPC override probe:

```sh
CANDIDATE_TUI_TITLE="native-mcp-ticket-${PROFILE}-candidate-${CANDIDATE_SHA}"
./lab vm --profile "$PROFILE" tui
```

Exit the TUI, then verify both updated ticket records independently in the
assigned guest store and confirm that neither TUI operation wrote into the
private workspace. The check reports only pass/fail:

```sh
assert_ticket_state_in_assigned_store "$ACTIVE_TUI_TITLE" active || exit 1
assert_ticket_state_in_assigned_store "$CANDIDATE_TUI_TITLE" active || exit 1
assert_node_options_marker_absent || exit 1
assert_workspace_has_only_known_sentinels || exit 1
echo "PASS: both SHA-specific tickets are updated in the assigned store; workspace is unchanged."
```

Test fail-closed behavior on the candidate SHA using a distinct nonexistent
assignment:

```sh
./lab vm --profile "$PROFILE" down
INVALID_CANDIDATE_STORE="${TICKET_STORE}-candidate-missing"
./lab vm profile mcp enable "$PROFILE" --ticket-store "$INVALID_CANDIDATE_STORE" || {
  echo "Cannot assign the distinct invalid candidate-SHA store." >&2
  exit 1
}
./lab vm --profile "$PROFILE" up || {
  echo "Cannot start the candidate-SHA invalid-store profile." >&2
  exit 1
}
assert_protected_ticket_store_is "$INVALID_CANDIDATE_STORE" || exit 1
assert_guest_path_absent "$INVALID_CANDIDATE_STORE" || exit 1
confirm_invalid_store_tui "candidate-SHA" || exit 1
# Confirm the first-party MCP server fails closed and no fallback store appears.
# Then confirm the invalid assignment stayed absent.
assert_protected_ticket_store_is "$INVALID_CANDIDATE_STORE" || exit 1
assert_guest_path_absent "$INVALID_CANDIDATE_STORE" || exit 1
assert_node_options_marker_absent || exit 1
assert_workspace_has_only_known_sentinels || exit 1
./lab vm --profile "$PROFILE" down
./lab vm profile mcp enable "$PROFILE" --ticket-store "$TICKET_STORE" || {
  echo "Cannot restore the candidate-SHA assigned ticket store." >&2
  exit 1
}
./lab vm --profile "$PROFILE" up
assert_protected_ticket_store_is "$TICKET_STORE" || exit 1
./lab vm --profile "$PROFILE" tui
```

Confirm both disposable tickets remain readable through the candidate-SHA MCP
server. Record each behavior against the SHA that actually ran it; an
implementation-SHA pass does not count as candidate-SHA evidence.

While still on the candidate SHA, test explicit disabled/no-store behavior:

```sh
# Exit the valid-store TUI first.
./lab vm --profile "$PROFILE" down
./lab vm profile mcp disable "$PROFILE"
./lab vm profiles show "$PROFILE"
./lab vm --profile "$PROFILE" up
test "$(./lab vm --profile "$PROFILE" exec -- \
  /usr/bin/stat -c '%u:%a' /etc/opencode/little-mester-mcp.json)" = "0:644" || {
  echo "The disabled guest MCP settings file is not root-owned mode 0644." >&2
  exit 1
}
DISABLED_SETTINGS="$(./lab vm --profile "$PROFILE" exec -- \
  /usr/bin/cat /etc/opencode/little-mester-mcp.json)" || exit 1
test "$DISABLED_SETTINGS" = '{"enabled":false,"schema_version":1}' || {
  echo "The candidate-SHA disabled settings are not the exact no-store form." >&2
  exit 1
}
./lab vm --profile "$PROFILE" exec -- /usr/bin/python3 -c \
  'import pathlib,sys; assert pathlib.Path("/workspace/.native-mcp-workspace-identity").read_text(encoding="utf-8") == sys.argv[1] + "\n"' \
  "$WORKSPACE_MARKER_VALUE" || {
  echo "The disabled candidate workspace identity check failed; stopping before TUI." >&2
  exit 1
}
./lab vm --profile "$PROFILE" tui
```

Confirm the protected JSON is exactly `{"enabled":false,"schema_version":1}`,
so it contains no store assignment. Confirm the guest still sees the
workspace marker, OpenCode remains usable, and the first-party MCP server does
not start. Exit the TUI and stop the profile. Re-enable the valid
`TICKET_STORE`, restart the candidate profile, and confirm both disposable
tickets are still readable:

```sh
./lab vm --profile "$PROFILE" down || {
  echo "Cannot stop the disabled candidate profile before restoring MCP." >&2
  exit 1
}
./lab vm profile mcp enable "$PROFILE" --ticket-store "$TICKET_STORE" || {
  echo "Cannot restore the candidate-SHA assigned ticket store." >&2
  exit 1
}
./lab vm --profile "$PROFILE" up || {
  echo "Cannot start the candidate profile after restoring MCP." >&2
  exit 1
}
test "$(./lab vm --profile "$PROFILE" exec -- \
  /usr/bin/python3 /usr/local/libexec/mcp-profile-settings.py --ticket-store)" = "$TICKET_STORE" || {
  echo "The candidate-SHA protected guest MCP setting was not restored." >&2
  exit 1
}
./lab vm --profile "$PROFILE" exec -- /usr/bin/python3 -c \
  'import pathlib,sys; assert pathlib.Path("/workspace/.native-mcp-workspace-identity").read_text(encoding="utf-8") == sys.argv[1] + "\n"' \
  "$WORKSPACE_MARKER_VALUE" || {
  echo "The restored candidate workspace identity check failed; stopping before TUI." >&2
  exit 1
}
./lab vm --profile "$PROFILE" tui
```

Run the native profile lifecycle acceptance command from an interactive host
terminal:

```sh
./lab vm --profile "$PROFILE" accept
```

Type only the exact profile/SHA phrase printed by the tool. Preserve the
resulting private lifecycle report under
`/run/user/<owner-uid>/little-mester-vm-acceptance/`.

Run the supported local development validation and read-only hosted evidence
workflow from the same exact-SHA checkout. Use an existing owner-controlled
secrets file; do not create or copy credentials for this procedure:

```sh
./lab vm prepare-dependencies development
./scripts/validate node
GH_SECRETS_FILE=/absolute/path/to/owner-controlled/secrets.env
test -f "$GH_SECRETS_FILE"
./scripts/gh-actions-evidence.py --secrets-file "$GH_SECRETS_FILE" \
  runs --pr 40 --sha "$CANDIDATE_SHA"
```

If the exact-SHA run is still active, wait only on that run, then save its
bounded metadata snapshot in the default owner-private XDG evidence directory:

```sh
RUN_ID='<run ID returned for the exact candidate SHA>'
./scripts/gh-actions-evidence.py --secrets-file "$GH_SECRETS_FILE" \
  wait --run-id "$RUN_ID" --interval 30 --timeout 5400
./scripts/gh-actions-evidence.py --secrets-file "$GH_SECRETS_FILE" \
  inspect --run-id "$RUN_ID" --save
```

Record the exact candidate SHA, lifecycle report path, development-validation
result, hosted run ID/status, saved evidence path, and every manual MCP outcome
in a separate owner-private `native-mcp-checks.txt` beside the lifecycle
report. Do not edit `report.json`. Record only pass/fail/blocked outcomes and
paths—not ticket contents, credentials, or raw authentication material. If the
report must outlive the host's volatile `/run/user` state, retain owner-approved
sanitized copies of both reports in the private evidence location; do not
weaken the evidence tool's path or permission checks.

After copying the exact `report.json` path printed by `accept`, create the
manual-results companion file with a restrictive umask and no-overwrite mode.
Replace each placeholder with the observed outcome; do not pre-mark checks as
passing:

```sh
REPORT_PATH='/run/user/<owner-uid>/little-mester-vm-acceptance/<fresh-id>/report.json'
REPORT_DIR="$(dirname "$REPORT_PATH")"
MANUAL_REPORT="$REPORT_DIR/native-mcp-checks.txt"
(umask 077; set -o noclobber; cat > "$MANUAL_REPORT" <<EOF
candidate_sha=$CANDIDATE_SHA
baseline_sha_no_settings=<PASS|FAIL|BLOCKED>
implementation_sha_no_settings=<PASS|FAIL|BLOCKED>
implementation_sha_explicit_disabled=<PASS|FAIL|BLOCKED>
implementation_sha_project_config_isolation=<PASS|FAIL|BLOCKED>
implementation_sha_node_options_probe_handshake_sentinel=<PASS|FAIL|BLOCKED>
implementation_sha_ticket_create_read_update=<PASS|FAIL|BLOCKED>
implementation_sha_invalid_store_fail_closed=<PASS|FAIL|BLOCKED>
implementation_sha_protected_settings_enabled_assignment=<PASS|FAIL|BLOCKED>
implementation_sha_store_path_override_rejected_no_write=<PASS|FAIL|BLOCKED>
candidate_sha_profile_update_settings_workspace_ticket_persistence=<PASS|FAIL|BLOCKED>
candidate_sha_no_settings_startup=<PASS|FAIL|BLOCKED>
candidate_sha_project_config_isolation=<PASS|FAIL|BLOCKED>
candidate_sha_node_options_probe_handshake_sentinel=<PASS|FAIL|BLOCKED>
candidate_sha_ticket_create_read_update=<PASS|FAIL|BLOCKED>
candidate_sha_invalid_store_fail_closed=<PASS|FAIL|BLOCKED>
candidate_sha_disabled_no_store=<PASS|FAIL|BLOCKED>
candidate_sha_protected_settings_enabled_assignment=<PASS|FAIL|BLOCKED>
candidate_sha_store_path_override_rejected_no_write=<PASS|FAIL|BLOCKED>
candidate_sha_workspace_marker_persisted=<PASS|FAIL|BLOCKED>
development_validation=<PASS|FAIL|BLOCKED>
hosted_run_id_and_status=<exact run ID and observed status>
saved_hosted_evidence_path=<owner-private saved evidence path>
EOF
)
test "$(stat -c '%a' "$MANUAL_REPORT")" = 600
```

### 6. Clean up only the disposable profile

After acceptance evidence is retained and reviewed, stop the profile, disable
MCP while it is stopped, and remove only this named profile:

```sh
./lab vm --profile "$PROFILE" down
./lab vm profile mcp disable "$PROFILE"
./lab vm --profile "$PROFILE" remove
```

The removal command requires typing `remove $PROFILE`; it permanently removes
that profile's private VM state (including its disposable guest ticket store),
units, and service accounts. It retains the host workspace, installed runtime,
and shared base. Remove only the exact workspace marker created by this
procedure after confirming its contents, then list and inspect the exact
`$WORKSPACE` path; remove it with `rmdir "$WORKSPACE"` only if it is empty
after removing the specific sentinel files created by this procedure. If
anything unexpected remains, preserve it for owner inspection—do not use
recursive deletion. Keep acceptance reports
until the owner explicitly authorizes evidence cleanup. Never prune shared
runtimes or clean unrelated profiles as part of this procedure.

```sh
test "$(cat "$WORKSPACE_MARKER")" = "$WORKSPACE_MARKER_VALUE"
rm -- "$WORKSPACE_MARKER"
find "$WORKSPACE" -mindepth 1 -maxdepth 2 -print || exit 1
rmdir "$WORKSPACE"
```

No acceptance mutation may target an existing authoritative ticket store.

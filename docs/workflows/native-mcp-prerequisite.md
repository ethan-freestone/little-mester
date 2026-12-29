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
2. Protected-config tests assert the v2 MCP schema, absolute runtime command,
   trusted working directory, minimal child environment, project-config
   isolation, and absence of `mcpServers` in generated OpenCode config.
3. MCP settings tests cover disabled/no-store, enabled/valid-store,
   enabled/missing-store, malformed settings, inaccessible or unsafe store,
   and refusal of arbitrary per-tool path overrides.
4. Profile-control tests prove settings are changed only through the owner
   boundary while stopped and survive runtime updates unchanged.
5. Concurrent mutation tests use disposable stores and overlapping operations.
   Supported writes must preserve index/ticket integrity and avoid lost
   updates; otherwise the supported access mode must reject a second writer.
6. Evidence-root tests cover default resolution under the user's XDG state
   root, ownership, mode, containment, symlink rejection, and documented
   cleanup/retention behavior.
7. Development-scope tests prove it covers the local validation toolchain
   without adding development-only packages to production, hosted CI, or
   owner-acceptance scopes.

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

No acceptance mutation may target an existing authoritative ticket store.

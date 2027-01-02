# Project planning hierarchy

Little Mester organizes work around outcomes, using the shallowest useful form:

**Idea → Phase → Milestone → Submilestone → Tasks / Acceptance Tests**

Levels are optional; this is guidance for planning, not a required ticket schema.

## Levels

- **Idea** — the overall objective or problem. An idea may fit in one PR or span
  multiple phases.
- **Phase** — one coherent, independently reviewable and mergeable increment.
  **One phase maps to one PR.** Small ideas may omit phases and deliver their
  milestones in one PR. Larger ideas use Phase 1, Phase 2, and so on; milestone
  numbering resets within each phase. A phase is complete when its required
  milestones are accepted and its PR is merged.
- **Milestone** — a requirement or demonstrable outcome needed by its parent
  phase/PR (M1, M2, ...). A milestone is not a PR. Give it clear acceptance
  conditions and evidence appropriate to the outcome. It can be accepted before
  its phase is complete.
- **Submilestone (optional)** — an independently verifiable part of a larger
  milestone (M1a, M1b, M2a, ...). Submilestones belong to their parent and do not
  create PRs by themselves; use meaningful outcomes, not arbitrary work steps.
- **Tasks and acceptance tests** — implementation, investigation, testing, and
  review work that supplies evidence for a milestone. A task is not automatically
  a milestone, and a passing unit test does not automatically accept its parent.

## Scale the structure to the work

Start shallow. A small idea can have M1 and M2 directly under one PR. If scope
grows, introduce phases and distribute existing milestones without losing their
history. Split a complex milestone into submilestones only when that makes
acceptance clearer. Split an oversized phase into separate phases/PRs when one
PR is no longer a sensible reviewable increment. Omit any level that adds no
clarity; do not require elaborate upfront decomposition for small ideas.

## Evidence and status

Report progress and acceptance precisely. These are evidence distinctions, not
new ticket lifecycle states:

1. Planned
2. Implementation in progress
3. Implemented but not verified
4. Verified by local tests
5. Verified by hosted or integration tests
6. Accepted
7. Merged (for a PR/phase)

Record the evidence that supports each claim. CI proves only what its checks
exercise; it cannot establish owner-only behavior it does not test. Accept each
milestone against its own relevant criteria and evidence. The parent phase stays
incomplete until every mandatory milestone is accepted **and** its PR is merged.

## Example: secure persistent Little Mester VM

**Idea:** Secure persistent Little Mester VM

**Phase 1 — PR #17**

- **M1: Persistent VM lifecycle**
  - M1a: Normal lifecycle
  - M1b: Safe recovery/reconciliation
- **M2: Protected OpenCode experience**
  - A1: Real-KVM acceptance
  - B0: Shared reusable primitives
  - B1: Composable CI stages
  - Owner functional acceptance
- **M3: Live host metrics**
- **M4: Final integration and acceptance**

Here A1, B0, and B1 are work packages beneath M2, not separate PRs. This
illustrates the hierarchy; it does not require changing historical tickets or
forcing existing project work into a new schema.

## Little Mester VM and development roadmap

This owner-refined roadmap records the intended order after the current VM
foundation work. Future-phase scopes and tool names are direction, not detailed
implementation requirements; refine acceptance when a phase approaches. Do not
create speculative tickets for every candidate capability.

### Phase 1 — Secure, usable VM foundation

The current usability integration is PR #21, targeting `feat/vm-approach-3`.
Finish the agreed implementation, independently review and test each child PR,
get the child PRs through CI and merge them into #21, then pass combined #21 CI
and automated acceptance. Perform real owner-host testing on Ariadne with actual
OpenCode use, and merge #21 into `feat/vm-approach-3` after acceptance. Its scope
includes:

- Independent persistent VM profiles and environments.
- Shared immutable SHA-addressed runtime installations, inventory and pruning.
- A simpler CLI and developer experience, host-metrics improvements, terminal
  interaction and settings fixes, and cross-distribution host support.

After #21 is accepted and merged into `feat/vm-approach-3`, the owner will create
a separate comprehensive cleanup PR from that branch and do the work inside the
new VM. This remains Phase 1's in-VM development acid test; it is not part of
#21. Retain the cleanup acceptance criteria already recorded on ticket #57.
The cleanup should materially reduce unnecessary code and complexity, retire
obsolete VM implementations and redundant infrastructure, consolidate logic,
simplify tests without sacrificing meaningful coverage, and reconcile tickets.
It also includes proportionate MCP comments/audit-validation maintenance (with
an owner-side update/restart if evidence shows it is needed), consolidation of
documentation into a small set of authoritative human-readable documents, and
an approachable README with clear prose, diagrams, quick-start instructions and
practical examples. Report before/after line
counts for production code, tests and documentation, plus the agreed category
breakdown, and name obsolete implementation paths removed. Do not set arbitrary
line-count targets or trade away readability, security or correctness.

Phase 1 consolidation keeps ticket reconciliation, comment maintenance, audit
validation and response-size improvements proportionate to the existing engine.
It does not implement or prototype the replacement project-management
application described under future Phase 1.5C; that work is not a Phase 1
acceptance gate.

> **Superseded planning input.** The lane inventory below predates ticket #75's
> persistent-VM lifecycle convergence. It is retained as historical context,
> not as a current CI map or authorization to restore a retired lane.

The earlier cleanup proposal compared four VM/guest acceptance lanes: transient
guest, fixed systemd singleton, no-QEMU two-workspace-service, and named-profile
KVM. Their helpers overlapped while their acceptance boundaries differed.
Ticket #75 retired the fixed-singleton and standalone namespace-diagnostic
qualification paths; the current source and remaining gates are mapped in
`docs/vm-lifecycle-consolidation.md`. Any future CI consolidation must keep
independent runner/failure/cleanup boundaries and reuse only plumbing or
assertions shown to have identical semantics. This paragraph is not a current
workflow or architecture change.

Provisional workspace-extensibility direction: Phase 1 preserves future options
without making the current one-assigned-development-workspace-per-profile
implementation a permanent `profile = one host directory/mount/service`
constraint. During owner-authorized #57/M4 consolidation, remove coupling only
where review finds it unnecessary; Phase 1.5/#61 may consider separate external
development-repository and Little Mester tickets/workflows/instructions/project
metadata directories. Phase 2 should account for independently assigned
resources and host-enforced read-only/read-write permissions for sibling/test
VMs; a later phase may consider richer contextual resources, multiple mounts,
or controlled owner-authorized live attach/remove. These placements are
provisional direction, not feature commitments or current-scope expansion.
Assignments remain explicit, least-privilege, isolated, and owner-controlled;
mutable metadata is data, never trusted executable configuration or privileged
runtime merely because of its location. Trusted executables and runtime remain
on their separately protected, pinned paths.

Phase 1 completes only after that cleanup, sustained development inside the new
VM, final acceptance and review; then the owner merges PR #17
(`feat/vm-approach-3`) into `main`. The new VM becomes the everyday Little
Mester development environment.

### Phase 1.5 — Local inference, VM maintenance and local-first project management

Profiles, multiple persistent environments, runtime pinning and the improved
CLI have been brought forward into #21; do not duplicate them. Phase 1.5 is
future work after Phase 1 completion and has three independently deliverable
workstreams:

- **1.5A — Local inference and resource management.** Retain the existing
  direction: suitable local backends (including llama.cpp or Ollama), model
  compatibility/configuration/selection, practical inference performance, GPU
  sharing across concurrent profiles, and sensible CPU/memory/GPU allocation.
- **1.5B — Everyday VM maintenance, recovery and Docker refinement.** Retain
  explicit profile-pinned runtime updates that preserve compatible guest state,
  safe rollback/recovery and a more approachable everyday maintenance
  experience; refine the Docker workflow as part of this independent
  workstream. The current compatibility repair uses Python libguestfs plus its
  appliance runtime (including supermin where required), so it adds host package
  preparation and cross-distribution package/binding/appliance maintenance, as
  well as an offline disk-edit path to validate and support. It is isolated to
  explicit profile updates, not ordinary startup or use. During consolidation,
  assess whether separately supplied immutable managed guest components can be
  selected or mounted alongside mutable persistent profile state; if so, normal
  Little Mester runtime updates may no longer need offline disk editing. This is
  a consolidation/Phase 1.5B opportunity only, not a guest-provisioning redesign
  or part of the current launcher-compatibility correction.
  Future storage-maintenance work should include guest capacity monitoring and
  warnings, per-profile storage reporting, safe explicit cleanup of disposable
  assets, capacity preflight for installs and runtime updates, supported
  persistent guest-disk expansion, and a clear boundary between disposable
  caches and persistent user state. Owner-reported incident (2026-12-27): the
  obsolete `merge-smoke-20261101-1950` recursive test profile was removed with
  the supported `lab-vm recursion-clean` command; reported guest root usage fell
  from 99.5% to 65%, with about 6.5 GiB free. This is a recorded owner
  observation, not independently measured acceptance. These roadmap items are
  deferred and are not implementation scope for the current upgrade PR or the
  legacy development guest. Phase 1.5B should also qualify properly supported
  recursive VM development and testing: isolated nested profiles; explicit
  resource and nesting-depth limits; safe lifecycle management; disposable
  workspace snapshots; storage accounting and cleanup; and independent
  security-boundary qualification. This is deferred roadmap scope only; the
  current upgrade PR does not implement recursion or alter legacy guest behavior.
- **1.5C — Local-first project management.** Develop the existing ticket engine
  into a lightweight, visually polished project-management application for
  human developers and AI agents. It should work independently of VM
  infrastructure and OpenCode while integrating naturally with both.

For 1.5C, portable, versioned JSON records remain authoritative and recoverable
through Git without a separate database backup. Databases, search indexes and
caches are disposable and reconstructable; evaluate SQLite before heavier
infrastructure and avoid requiring an externally administered project server.
Support repository-embedded project metadata and separately assigned Git-backed
metadata repositories, with multiple checkouts, VM profiles and agents
collaborating without conflicting authoritative stores. Make unpublished
project state visible in an approachable publication/synchronization workflow.

The planned experience covers multiple projects, boards, roadmaps, plans,
phases, milestones and tickets; priorities, labels, assignments, dependencies
and blocked work; individually statused acceptance criteria; test results,
qualification evidence and PR/commit associations; human/agent activity,
comments and execution history; and useful search, filters and progress
dashboards. Keep current actionable state separate from historical commentary,
execution records, evidence and audit history. Routine MCP responses should be
token-efficient rather than returning enormous ticket histories.

Use one shared application engine through a polished standalone web interface,
MCP tools for OpenCode and other agents, and a CLI. Explore native OpenCode
integration without making the product depend on OpenCode; preserve the option
of future IDE integrations. Before implementation, evaluate Taskwondo,
Taskboard, Kanban MCP, OpenProject and Plane. Reuse suitable components where
they fit, but retain the Git-backed JSON authority requirement. Preserve and
migrate existing ticket IDs, criteria, comments, evidence and meaningful
history. On a fresh machine, published Git-backed records must reconstruct the
complete experience without a database restore or external application server;
concurrent collaboration, integrity, portability, performance and efficient
context retrieval are also explicit acceptance considerations.

Do not choose a frontend framework, database, record layout or third-party
application at roadmap stage. Refine detailed design and acceptance when 1.5C
approaches, and reconcile existing ticket-engine ideas then instead of creating
dozens of speculative implementation tickets now. Develop Phase 1.5 inside the
new VM where appropriate, without making 1.5C dependent on VM infrastructure.

### Phase 2 — Disposable test VM orchestration

Build controlled host-side provisioning, acceptance and cleanup for disposable
candidate VMs, so testing changes cannot modify or endanger the persistent
development VM. Provision from exact identifiable candidate revisions in
independent temporary environments, with bounded resource allocation and
concurrency, automated acceptance, structured results/logs/diagnostics,
reliable cleanup, and isolation between candidates, persistent VMs and the
host. Test VMs run as siblings of the development VM on the physical host, not
through nested virtualization. Reuse Phase 1 profile/runtime infrastructure
where appropriate. Phase 2 is host orchestration; agent-facing MCP access is
Phase 3 work.

### Phase 3 — MCP bookshelf, project intelligence and developer workflows

Make Little Mester a productive day-to-day engineering environment with
curated tools, token-efficient context, persistent project knowledge and
refined workflows. Prefer local-first, open-source and Git-friendly approaches;
selectively enable capabilities; make network, filesystem and credential
permissions explicit; and reuse OpenCode or existing tools instead of
unnecessarily reinventing them. These are independently deliverable candidate
workstreams, not a commitment to every named tool:

- **3A — MCP and tooling bookshelf:** lightweight configuration, pinning,
  enabling and disabling of selected tools/servers, including project-specific
  capabilities; do not build a bespoke framework where existing configuration
  suffices.
- **3B — Test orchestration MCP:** narrowly expose approved Phase 2 requests,
  acceptance operations, results and cleanup. Do not expose unrestricted host
  shell, sudo, hypervisor access, or authority to replace the persistent runtime.
- **3C — Documentation quality:** evaluate Textlint MCP, Vale, Markdownlint and
  Lychee; establish reusable human-facing review workflows without proliferating
  temporary Markdown documents.
- **3D — Codebase intelligence and context efficiency:** benchmark candidates
  such as Serena, Aider-style maps, GitNexus, CodeGraphContext, SCIP and
  Repomix. Measure token use, latency, navigation accuracy and task success for
  real work across Python, Java, Groovy, JavaScript and TypeScript. Retain
  overlapping tools only when their value is complementary.
- **3E — Persistent project knowledge:** keep authored knowledge, instructions,
  decisions and observations reviewable and Git-backed. Derived indexes/caches
  must be disposable and reconstructable from clean checkouts; do not make an
  opaque database the sole home of irreplaceable knowledge.
- **3F — Application testing and debugging:** investigate Playwright MCP,
  Chrome DevTools MCP, Semgrep and MCP Inspector for meaningful real-application
  evidence and diagnosis.
- **3G — Connected research and repository integrations:** consider Fetch,
  Context7 and GitHub integrations. Read-only GitHub access may reduce manual
  reporting; authenticated writes, pushes and merges remain owner-controlled
  unless a later decision explicitly changes that policy. Control network
  access and credentials explicitly.
- **3H — Everyday workflow refinement:** improve planning/review proportionality,
  task-specific workflows, model selection/delegation, agent/worktree and
  stacked-PR coordination, owner handoffs, context/session continuity, ticket
  lifecycle, docs, and proportionate testing/acceptance. Measure real task time,
  token use, model effectiveness, owner interventions, rework and reliability.
  Refine workflows throughout Phase 3, not only in its final PR; optimize
  engineering outcomes rather than tooling or process complexity.

### Phase 4 — Bounded autonomous development and self-correction

Build on Phases 2 and 3 so Little Mester can implement a candidate, provision an
isolated test environment, run relevant tests/acceptance, diagnose and correct
failures, and repeat within explicit time, resource and retry budgets. Collect
evidence and prepare a reviewed candidate for owner approval. Production
runtime updates, destructive operations and final merges remain owner-controlled.
Phase 3 supplies tools and workflows; Phase 4 coordinates them into bounded
engineering cycles.

### Phase 5 — Security, architecture and complexity reconciliation

Review capabilities added in Phases 1.5–4 for security boundaries and
permissions, host orchestration/MCP exposure, credentials, failure/recovery,
unnecessary complexity, redundant tools, test quality and documentation
accuracy. Do not repeat foundational cleanup already completed in the Phase 1
cleanup PR.

### Phase 6 — Final retirement and housekeeping

Retire any remaining legacy implementations, obsolete resources, branches and
tickets; reconcile repository policies and complete final cutover. Do useful
housekeeping earlier when appropriate rather than retaining obsolete
infrastructure solely for this phase.

After Phase 1, prefer small, independently reviewable and mergeable PRs directly
to `main` wherever practical. Use phases, milestones and tickets to group work;
do not require every capability in a phase to land through one enormous branch.
Use Little Mester daily and improve it through actual experience.

## Future architectural intent — not implemented

Eventually, Little Mester should manage plans as structured, validated,
programmatically accessible records through modular MCP capabilities, rather
than treating Markdown semantics as the machine-readable source of truth. Plans
should have stable identities and explicit, potentially many-to-many links to
existing tickets: plans may span multiple tickets, and tickets may belong to
multiple plans. This hierarchy is the default planning strategy, not the only
strategy the future architecture must support. Markdown remains suitable for
documentation today. **This is future intent, not an implemented feature.**

### Programmable, provider-independent engineering framework

This is a **confirmed product and architectural direction**, not a current
implementation mandate. It is outside the native MCP prerequisite and must not
renumber or expand the consolidation child PRs. Detailed design and
implementation follow consolidation in appropriately scoped, independently
reviewed work.

#### Confirmed product requirements

- Little Mester owns durable, portable, provider-independent project and
  workflow state: context, instructions, tickets, evidence, decisions, findings,
  handoffs, execution state, and the history needed to resume work. The
  underlying AI client and model are replaceable execution mechanisms, not the
  authority for this state. OpenCode, Claude Code, Codex, Antigravity, and other
  clients are examples of possible integrations, not a promised support matrix.
- Engineering processes are configurable and extensible workflow definitions,
  not a fixed set of hardcoded operating modes. Definitions must be capable of
  expressing human-led pair programming, bounded delegation, autonomous
  multi-agent work with configurable human decision points, and longer-running
  work driven by objectives and constraints. These are examples of expressible
  arrangements, not predefined product modes. Human involvement can change
  during a task without losing its authoritative state or handoff.
- Logical agent roles and required capabilities are distinct from provider or
  model selection. Provider-specific adapters may expose intended integration
  mechanisms and explain capability differences without making project
  workflows depend on one client.
- Personal preferences and the current Little Mester development process are
  not core product assumptions. Users must be able to adopt, modify, extend,
  version, share, and reuse engineering configurations across projects and
  repositories, including maintaining different configurations for different
  work.
- Configuration composition and inheritance must support appropriate global,
  project, workspace, profile, and other scopes without assuming a
  one-to-one relationship among repositories, workspaces, profiles, ticket
  stores, or workflow definitions. Associations and resource assignments remain
  explicit where ambiguity or security requires it.
- Canonical project and workflow instructions are managed independently of
  clients. Little Mester may generate client-specific files such as `AGENTS.md`,
  `CLAUDE.md`, or equivalent supported instructions from those definitions.
  Keep Little Mester-specific context outside third-party source repositories
  wherever the client permits it; generated repository-local instructions must
  remain attributable to their canonical source.
- Delegated results must be collected into the parent workflow's durable
  state. Workflow transitions, handoffs, decisions, evidence, and approval
  gates must be inspectable and enforceable where required, rather than
  depending on a provider's conversation history.
- Users should be able to discover capabilities and supported operations,
  inspect versioned schemas, receive useful validation diagnostics, and test or
  simulate workflows where appropriate. Little Mester should help translate a
  conversationally described process into proposed workflow definitions,
  policies, instructions, or extensions, and explain when a capability is
  unavailable or needs an extension.
- Autonomy, delegation, workflow policy, permissions, and execution-provider
  selection are conceptually distinguishable. Moving toward greater autonomy
  must not grant additional permissions, bypass approval gates, or weaken
  protected host/security policy. Agent-authored configuration changes remain
  proposals subject to the appropriate owner-controlled authorization.

#### Open architectural questions—not implementation decisions

Investigate which capabilities belong in workflow definitions, execution
coordination, or other mechanisms; do not preselect an engine decomposition,
number of services or MCP servers, configuration language, storage layout,
extension mechanism, or provider adapter architecture. Prefer composable,
documented contracts, appropriate upstream integration points, durable state,
and demonstrable requirements over speculative abstractions. Declarative
configuration and programmatic extension interfaces are options to evaluate,
not settled choices.

#### Roadmap implications

- Future project-management and ticket work (including Phase 1.5C) should
  evaluate durable identities and explicit associations among plans, tickets,
  repositories, contexts, evidence, and execution history without assuming
  they share a single scope or store.
- Phase 3 work should investigate reusable workflow/configuration composition,
  canonical context and instruction management, provider adapters, capability
  discovery, and extension contracts. The current ticket MCP remains a narrow
  prerequisite and must not become the assumed workflow engine or sole state
  model.
- Phase 2/4 orchestration work should preserve independently configurable human
  decision points and durable parent/delegate handoffs. Any autonomy
  investigation must keep policy and permissions independently enforced.
- Consolidation must preserve existing security boundaries and avoid
  unnecessarily coupling project state or workflow semantics to OpenCode, one
  workspace/profile/store mapping, or the current owner-development workflow.

## Phase 1 consolidation delivery sequence

Consolidation is delivered through sequential child PRs
against refactor/vm-consolidation, based on feat/vm-approach-3.

Before child PR 1, a separately reviewed workflow-enablement prerequisite PR
must qualify the native named-profile MCP and development workflow. This is a
prerequisite, not a renumbering of the child PR sequence below.

1. Development workflow, performance and baseline
2. Legacy implementation removal
3. Shared architecture and code consolidation
4. Lifecycle UX and upgrade orchestration
5. Testing, CI and automated acceptance
6. Ticket store and project planning reconciliation
7. Documentation and developer experience
8. Final Phase 1 qualification

Each child follows Sol -> Luna -> Sol planning, implementation
and independent review, with applicable local validation,
hosted CI and owner acceptance.

Preserve existing security boundaries and qualified functionality.
Prefer supported upstream mechanisms, reduced complexity and
measurable improvements over additional custom infrastructure.

### Consolidation child 1: development and performance baseline

Before restructuring the implementation, establish reproducible
code-size, architecture, resource-use and performance measurements.

Qualify the named-profile self-development workflow, including
worktree-aware agent review, ticket tooling and CI evidence.

Investigate and address evidenced performance bottlenecks without
weakening existing qualification or security guarantees.

Retain baseline measurements for comparison during final Phase 1
qualification.

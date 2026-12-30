# OpenCode Customisation Decisions (J)

> **What goes in here:** Decisions about how OpenCode v2 is configured, customised, and extended in little-mester. Covers plugins, TUI slots, config locations, the metrics sidecar, and exit-confirmation.
>
> **Read before every session:** [docs/DECISIONS.md](DECISIONS.md) §⚠️ Read before every session.

---

## J. OpenCode customisation (v2)

### Current status
- Done: logo plugin rewritten to the v2 plugin contract; config wiring moved to v2 mechanisms (J.2).
- Owner reports that Claude qualified the replacement/fallback plugin behavior against OpenCode 2.6.7. This is owner-provided qualification, not an independent physical-terminal acceptance result.
- The stock-logo replacement is intentionally version-sensitive and depends on the 2.6.7 home-screen render tree; `home.footer` remains the supported fallback (see J.4).

### J.1 We run OpenCode v2. Do not use v1 docs or examples.

We install `@opencode/cli` (v2). The `opencode-ai` package is v1. Most search results, blog posts and plugin repos describe v1, and **v1 plugin code does not run in v2**.

| | v1 (do NOT use) | v2 (use this) |
|---|---|---|
| TUI/CLI config file | `tui.json` | `cli.json` (global only, no project-local file) |
| Plugin list key | `"plugin": [...]` | `"plugins": [...]` |
| Config location override | `OPENCODE_TUI_CONFIG` | `OPENCODE_CLI_CONFIG_CONTENT` (inline JSON) |
| Package import | `@opencode-ai/plugin/tui` | `@opencode/plugin/tui` |
| Entry point | `export default { id, tui(api) }` | `export default Plugin.define({ id, setup(context) })` |
| Slot registration | `api.slots.register({ slots: { home_logo } })` | `context.ui.slot({ <placement>: "<slot>", render })` |
| Slot names | `home_logo`, `sidebar_content` | dotted: `home.footer`, `sidebar.content`, ... |

A legacy `tui.json` is read **only once by the migration routine** to populate `cli.json`
(`packages/cli/src/config/migrate.ts`); it is not a live config file. Shipping one has no effect on
plugin loading and must not be used to register plugins or keybinds.

**Before changing any plugin or TUI config, read the v2 docs (not the v1 docs):**
- https://opencode.ai/v2/docs/build/plugins/cli (writing TUI plugins, slot list)
- https://opencode.ai/v2/docs/cli/plugins (loading plugins, discovery paths)
- https://opencode.ai/v2/docs/cli/config (every `cli.json` setting)
- https://opencode.ai/v2/docs/build/plugins/migrate-v1 (what changed from v1)

### J.2 Where config lives in the legacy agent container

- **Server config** (`opencode.json`: providers, models, permissions): baked to `/etc/opencode/opencode/opencode.json`, selected by `OPENCODE_CONFIG`. This works. Local models appear.
- **CLI/TUI config** (`cli.json`, plugin list): supplied by the `OPENCODE_CLI_CONFIG_CONTENT` env var in the Dockerfile.
- **Plugin files**: baked to `/etc/opencode/plugins/<plugin-name>/`.
- **For this legacy agent container only, do not bake OpenCode config or plugins under `/home/agent` or `~/.config/opencode`.** `/home/agent` is a tmpfs (see [DECISIONS.md](DECISIONS.md) §A.4), so anything copied there at build time is hidden at runtime. This container-specific rule does not apply to persistent VM profiles, where v2.2.5's native `cli.json` must be user-writable under the guest user's XDG config directory.
- Check that `compose.yaml` does not override or unset `OPENCODE_CONFIG` or `OPENCODE_CLI_CONFIG_CONTENT`.

Dockerfile:
```dockerfile
RUN npm install -g @opencode/cli && opencode --version

COPY opencode/opencode.json /etc/opencode/opencode/opencode.json
COPY opencode/plugins/little-mester-logo/ /etc/opencode/plugins/little-mester-logo/

ENV OPENCODE_CONFIG=/etc/opencode/opencode/opencode.json \
    OPENCODE_CLI_CONFIG_CONTENT='{"plugins":["/etc/opencode/plugins/little-mester-logo"]}'
```

### J.3 Logo plugin

Canonical source (single copy, no duplicates):
```
agent/opencode/plugins/little-mester-logo/
  package.json    { "name": "little-mester-logo", "type": "module", "exports": { "./tui": "./tui.tsx" } }
  tui.tsx         Plugin.define({ id: "little-mester.logo", setup(context) { return context.ui.slot({...}) } })
```

- The obsolete `agent/opencode/tui.json` and loose legacy logo `.txt`/`.tsx` assets are absent; the managed plugin directory is canonical.
- Colors come from `context.theme` tokens (the docs use `context.theme.text.base`), not string names like `"primary"`.
- `render` must return JSX, not a component reference.
- `setup` returns the unregister function from `context.ui.slot(...)`.

### J.4 Logo behavior and qualification boundary

This is a temporary compatibility workaround, not an upstream logo API. The managed plugin registers through the documented `home.footer` slot, then on the pinned and qualified OpenCode 2.6.7 layout makes a bounded best-effort search for the stock home-screen block logo and portals the Little Mester mark into that renderable. It relies on renderable ancestry/children and a block-glyph heuristic. If the expected layout cannot be identified, it uses the supported footer slot; `place: "footer"` skips replacement deliberately. If discovery or custom rendering fails, the stock interface is left visible and plugin errors are contained so OpenCode startup, session navigation, input, resizing and other plugins remain usable. This workaround must be reviewed on every OpenCode upgrade. Prefer an official upstream logo slot as soon as one exists, and remove this portal/layout workaround as a required part of that upgrade before accepting the new runtime.

The mark is eligible at widths of at least 72 columns and heights of at least 24 rows (including 80×24); smaller terminals keep the stock logo when located, and unsafe/failed rendering leaves stock UI untouched. It restores stock children on cleanup. Neutral tones derive from the active light/dark theme and window lights remain orange (`#fab283`, configurable with `lights`); “Made in Sheffield” is retained. Owner reports Claude qualification for theme switching, 80×24, smaller-terminal fallback, resize, session navigation/home return and explicit footer placement on 2.6.7. Source/contract regressions do not replace a real TUI check. After hosted CI, owner visual acceptance should cover light and dark themes, 80×24, a smaller terminal, resize both ways, navigating away and home again, normal input/session use, default footer fallback and explicit `place: "footer"`; confirm stock UI remains intact if replacement is unavailable. Record that evidence separately from hosted CI.

`context.theme` uses documented theme tokens; the plugin does not patch or fork the OpenCode binary. The owner-provided adaptive SVG is to be stored unchanged at `agent/branding/little-mester.svg` and used as the sole reusable README brand source.

### J.5 Verifying and debugging

- TUI rendering is guarded statically by `scripts/check-tui-jsx.py` (see §J.9) — it catches the JSX
  mistakes that make a slot die at render time. It is run by `tests/tui-jsx.bats` in the normal
  `bats /workspace/tests/` suite. It cannot prove that a slot *looks* right; for that, drive the
  real TUI (see §J.9) or render the slot headlessly.
- To confirm the plugin loads at all (separately from whether the slot renders), add `context.ui.toast.show({ message: "little-mester logo plugin loaded" })` at the top of `setup`.
- The v2 docs say to confirm a plugin's ID and source appear in the active plugin list.
- `console.log` from a TUI plugin may not appear in server logs.
- For **server-side** plugins, the log line `loading plugin id=<path> entrypoint=file://<path>/index.ts` confirms the plugin was picked up. The server also hot-reloads: a new file under `<project>/.opencode/plugins/` or `<global-config>/plugins/` is picked up without a restart.

### J.6 Custom tools in v2 are plugins, not markdown files

- There is **no** `tools/` directory convention in v2. A markdown file in `tools/` (the v1 way) registers nothing — opencode v2 silently ignores it.
- Custom tools are registered from a plugin via `ctx.tool.transform((editor) => editor.add({ name, description, input, execute }))`. See https://opencode.ai/v2/docs/build/plugins/ (section "Tools").
- Plugin discovery paths: `<global-config>/plugins/<name>/index.ts` and `<project>/.opencode/plugins/<name>/index.ts`. A plugin package keeps its server entry (`index.ts`) and optional TUI entry (`tui.ts`) together.
- **Server-side** plugins (tools, commands, transforms) belong in the **server** config's `plugins` array (`opencode.json`). **TUI-only** plugins belong in the CLI plugin list (`cli.json` / `OPENCODE_CLI_CONFIG_CONTENT`).
- `agent/opencode/opencode.json` is **generated** by `scripts/regen-configs` — anything added to it by hand is lost on the next regen. Add it to `gen_opencode_json()` instead.
- Our implementation: `agent/opencode/plugins/host-metrics/` → baked to `/etc/opencode/plugins/host-metrics/` → listed in the generated `opencode.json`. It registers the `get_host_metrics` tool.

### J.7 The metrics sidecar must bind 0.0.0.0 in its own netns

- A container binding `127.0.0.1` is reachable **only from inside that container**. Sibling containers reach it by container IP / Docker DNS, which requires a bind on `0.0.0.0` (or the container IP).
- `0.0.0.0` inside the container netns is **not** "exposed to the host": exposure to the host is controlled by `ports:` in compose, which we deliberately do not set. The `internal: true` network has no route off the Docker network.
- Consequence for verification: host-side scripts cannot `curl 127.0.0.1:19532`. They must run a client container attached to the compose network — see `scripts/verify-metrics.sh`.
- Host paths mounted into the sidecar must match the constants in `gather.py` exactly (`/host/proc`, `/host/hwmon`, `/host/thermal`). A mismatch fails silently and yields empty readings, so `scripts/verify-metrics.sh` audits the mounts (criterion A9).
### J.8 Metrics sidecar ring buffer + TUI sparkline (ticket-011)

- The old 2s TTL cache meant that polling at sub-TTL intervals always returned stale data.
  Replaced it with a **daemon sampler thread** that runs `_aggregate()` every 500ms and feeds both
  a `_latest` snapshot and a rolling-ring (max 240 entries) of historical samples.
- New `GET /history?n=N` endpoint returns the last N ring-buffer samples as JSON, used by the TUI
  plugin to seed charts immediately on mount instead of starting blank.
- The TUI plugin (`host-metrics-tui`) renders in `append: "sidebar.footer"` — a compact one-line
  sparkline (GPU util + VRAM bars) by default; clicking toggles an expanded detail view with GPU
  util / VRAM % time-series charts, temperature, and system overview.
- The plugin is baked to `/etc/opencode/plugins/host-metrics-tui/` via Dockerfile and listed in the
  `plugins` array of both `opencode.json` and `scripts/regen-configs`.
- V2 TUI reactivity (how data changes trigger render updates) is **confirmed** — see §J.9. The plugin
  keeps its data in a `createSignal<State>` and reads `props.state()` **inside the JSX expressions**
  (never hoisted into a local), so Solid re-renders the slot on every poll.
- The compact view is **two short lines** (`GPU 98% ▁▃██████████████` / `VRAM 7.2/8.0G 58°C`), sized
  for the narrow sidebar; the expanded view stacks one row per metric plus CPU/RAM overview.

### J.9 OpenTUI text rules (verified — a `<text>` inside a `<text>` kills the slot)

**The crash.** The v2 TUI renders plugin JSX through `@opentui/solid`. A `<text>` element is a
`TextRenderable`; a `<text>`'s children may only be **strings, `TextNodeRenderable` instances or
`StyledText`**. A `TextRenderable` is none of those, so nesting one inside another makes the
renderer call `TextNodeRenderable.add()` with an illegal value and throw:

```
TextNodeRenderable only accepts strings, TextNodeRenderable instances, or StyledText instances
    at add (TextNode.ts:126)
    at _insertNode (reconciler.ts:112)
```

OpenCode catches that and shows `little-mester.host-metrics-tui crashed in slot sidebar.footer: …`.
The slot then renders **nothing at all** — the plugin does not "look wrong", it is simply absent.

**The rules.**

| # | Rule | Consequence |
|---|------|-------------|
| R1 | Inline fragments inside a `<text>` must be `<span>` | `<span>` is a `TextNodeRenderable`; a nested `<text>` is not |
| R2 | A `<span>` takes its colour from `style={{ fg: "#rrggbb" }}` | a bare `fg=` prop on a span is **silently ignored** (only `<text>` understands it) |
| R3 | Bold is `<strong>` (or `<b>`) | `style={{ fontWeight: "bold" }}` is **silently ignored** — the style object understands `bold`/`italic`/`underline`/`dim`, not `fontWeight` |

The full inline catalogue is `box, text, input, select, textarea, ascii_font, tab_select, scrollbox,
code, diff, line_number, markdown, image, span, strong, b, em, i, u, br, a` — `span`/`strong`/`b`/`em`/`i`/`u`
are the inline ones. There is no `<bold>` element (the ticket-011 sketch used one).

**Why a static check.** These mistakes do **not** fail at plugin load time — they fail while the slot
renders, i.e. only in a running TUI. So `scripts/check-tui-jsx.py` checks them statically (R1/R2/R3)
and `tests/tui-jsx.bats` runs it over every `agent/opencode/plugins/*/tui.tsx`. On the pre-fix file it
reports all 10 nested-`<text>` sites and all 5 `fontWeight` sites.

**How it was verified** (OpenCode 2.1.2, `@opentui/core` 0.6.x):

1. *Headless* — render the slot in a real `@opentui/solid` renderer (`testRender`) with bun + FFI:
   the old file throws the exact error above, the new file renders both compact and expanded views.
2. *Live* — run the real TUI in a pty, type a prompt, press `<leader>b` (`ctrl+x`, then `b`) to toggle
   the sidebar, and read the screen:
   - old plugin → `crashed in slot … TextNodeRenderable only accepts …`, no metrics at all
   - new plugin → `GPU 98% ▁▃██████████████` / `VRAM 7.2/8.0G 58°C`, no crash

**Gotcha for live tests:** OpenCode auto-discovers every plugin directory under the global plugin
dir, so a "fixed" copy outside `/etc/opencode/plugins` does *not* replace the baked-in one — the old
plugin still loads and still crashes. Point `OPENCODE_CONFIG` at a private config directory whose
`plugins` array lists only the copy under test.

### J.10 Exit confirmation (ticket #37)

**Decision.** Ctrl+C is the only keyboard exit trigger, and it opens a visible confirmation dialog.
There is **no instant quit**: Ctrl+D, `<leader>q` and single-letter keys do not exit. While the
dialog is open, `Y`/`y` or `Q`/`q` confirms; `Esc`, `N`/`n` or Ctrl+C cancels; every other key is
swallowed so nothing leaks into the prompt. While the dialog is closed the plugin captures **only**
Ctrl+C — `y`, `Y`, `q`, `n` etc. type normally.

A literal "Ctrl+C+Q" chord is impossible: a terminal sends Ctrl+C as one control byte. The close
sequence is therefore **Ctrl+C, then Q** (Q presses the dialog's confirm action).

**Why the first implementation failed (verified against OpenCode 2.1.4 source).**

1. The overlay used slot `"root"`, which is not in the v2 `SlotMap` (`app`, `home.footer.*`,
   `prompt.footer.*`, `session.composer.top`, `session.panel`, `sidebar.content`, `sidebar.footer`).
   `"root"` is never mounted, so `setShow(true)` rendered nothing.
2. The plugin registered `y`, `Y`, `q` and `escape` as always-on global commands, so those letters
   were swallowed even with the dialog closed.
3. `agent/opencode/tui.json` is v1 config and is not loaded by v2, so its `app_exit: "q"` never
   applied — and OpenCode's default `app.exit` (`ctrl+c,ctrl+d,<leader>q`) stayed live, which is why
   Ctrl+D still quit instantly.

**Implementation contract.**

- Use `context.ui.dialog.show(...)` (a real modal dialog), not a slot overlay. `DialogProvider`
  pushes the `modal` input mode for the dialog's lifetime.
- Confirm/cancel keys live in a `mode: "modal"` keymap layer that is also `enabled: () => open()`.
  They are unreachable unless this specific dialog is open.
- The only global command is `ctrl+c` with `priority: 100`, which beats the prompt's own
  `prompt.clear` (`ctrl+c`) binding. That layer is disabled while the dialog is open so Ctrl+C
  cancels instead of reopening.
- `app.exit` is set to `"none"` and `prompt.clear` to `"none"` in
  `OPENCODE_CLI_CONFIG_CONTENT` (`agent/Dockerfile`). `app.exit` remains dispatchable **by command
  id**, so confirming calls `context.keymap.dispatch("app.exit")`; no keybinding is needed.
- Consequence: Ctrl+C no longer clears the prompt (owner accepted the workflow change). `/exit` and
  the other slash aliases still exist as deliberate, typed commands.
- `agent/opencode/tui.json` is deleted: dead v1 config that would have bound exit to a single `q`.

**Verification.** Static checks: `tests/tui-jsx.bats`, `tests/exit-confirm.bats`. The live check
`scripts/verify-exit-confirm.py` drives a private standalone TUI through a pty using a temporary
HOME and disposable workspace, and asserts Ctrl+D is inert, `yq` types with the dialog closed,
Ctrl+C opens the dialog, Esc/N/Ctrl+C cancel without exiting, and uppercase Y and Q confirm exit.
The updated sequence passed against OpenCode 2.2.5 in the agent container on 2026-11-11. This
establishes local pinned-binary behavior only; target-terminal clipboard canary and protected-guest
configuration/provenance checks remain separate acceptance work. The image must be rebuilt/restarted
for the baked `/etc/opencode` copy to replace any stale running copy.

### J.11 OpenCode 2.2.5 project-config isolation probe (#55)

The disposable `tests/opencode-project-config.test.py` probe uses the exact OpenCode 2.2.5
binary, temporary HOME/config/XDG directories and a separate writable project containing
conflicting `opencode.json` and `.opencode/opencode.json` values. Without a guard, both
project files appear in `opencode debug config --standalone`. With
`OPENCODE_DISABLE_PROJECT_CONFIG=1`, both disappear from the discovered configuration
sources and the protected config still reports updates disabled and sharing disabled. The
probe also installs a test-authored benign project plugin whose only effect is writing a
sentinel file inside the disposable test root. The marker is created without the guard and
not created with `OPENCODE_DISABLE_PROJECT_CONFIG=1`, proving that this pinned binary also
suppresses project plugin discovery in this isolated probe. This confirms discovery behavior
and reported protected values; it does not independently establish the final effective
runtime config or the protected guest's launch enforcement.

For the protected parent guest, #54/#55 must provision immutable root-owned config/plugin
assets separately from the writable workspace and set the project-config guard in the
protected OpenCode launch environment. This local probe does not show that the v3 guest
currently has such config/assets, that the launch environment is non-overridable, or that
project plugins are not loaded; those remain acceptance requirements.

### J.12 Remote terminal clipboard-write mitigation (#55)

Treat guest/OpenCode output as untrusted terminal control data. In the **owner's selected
terminal profile**, disable OSC 52 / remote clipboard writes (or the terminal's equivalent
remote-clipboard integration) before using the parent TUI. `EscapeChar=none` only disables
OpenSSH's own escape commands; it is not an OSC 52 defense. Until the owner records the
terminal name/version and passes a harmless clipboard canary, assume clipboard writes may
reach the host clipboard and do not leave sensitive clipboard contents available while
attached. Do not claim this mitigation is active based only on an SSH setting.

Owner canary (run only in the selected terminal; this attempts to set clipboard contents to
the non-secret text `LM-CLIPBOARD-CANARY`):

```sh
printf '\033]52;c;TE0tQ0xJUEJPQVJELUNBTkFSWQ==\a'
```

After the terminal-specific OSC 52 block is enabled, verify the clipboard did **not** change
to the canary text. Record the terminal profile and observed result on #55. This repository
does not know which terminal/profile the owner uses, so its protection and residual behavior
remain unverified until that check is returned.

### J.13 OpenCode version policy and 2.6.7 candidate

OpenCode `2.6.7` is the reviewed upgrade candidate, not yet a promoted
production runtime. Managed-service persistence, full metrics/auth qualification,
hosted KVM and physical-owner acceptance remain separate gates. The exact version
and npm artifact integrity policy is centralized in `lib/vm/opencode-version.py`;
no floating `latest` install is permitted.

Fresh guest provisioning verifies the npm wrapper and both Linux x64 package
artifact SRI values before installing 2.6.7. Compatibility/readiness probes and
owner acceptance require the exact output `opencode v2.6.7`. The complete
runtime TUI plugin contract (exit confirmation, footer logo, and host metrics
where available) must be exercised against that binary before promotion.

The offline profile update now has a fixed, bounded OpenCode package adapter for
an existing 2.2.5 profile. It verifies the target runtime contract and upstream
artifact identities, materializes only enumerated Linux x64 package files
without running npm lifecycle scripts, durably gates profile startup before
guest mutation, and publishes the runtime pin only after package and launcher
verification. An interrupted transaction is recovered by retrying the same
target; source and target runtimes remain protected while the gate is pending.
This preserves the existing disk and user state in synthetic coverage, but is
not yet real-guest or physical-owner acceptance. Data compatibility is
forward-only after first launch, so recovery is not a binary rollback after the
upgraded CLI has been used. Do not recreate or delete a persistent disk as an
upgrade workaround.

The candidate upgrade investigation found no documented native setting for
changing the TUI dialogue background. OpenCode themes configure semantic colors,
and TUI plugins can render documented slots, but a global dialogue-background
override is not established as supported; keep the dialog's native theme tokens
and do not add a private renderer patch.

Official OpenCode documentation distinguishes Anthropic API-key authentication
from Claude Agent. Claude subscription use is documented through an installed
Claude Code login (`claude auth login`) consumed by the Claude Agent integration;
that does not establish subscription-backed native Anthropic-provider OAuth in
OpenCode 2.6.7. This candidate does not claim or add that path. Exact 2.6.7
Claude subscription behavior remains unverified.

### J.14 Native settings in persistent VM profiles

OpenCode v2.2.5 reads and writes CLI/TUI settings at
`$XDG_CONFIG_HOME/opencode/cli.json`. The protected guest runner now sets
`XDG_CONFIG_HOME=/home/mester/.config`, so ordinary settings edited through
`Ctrl+P` → **Open settings** persist on the guest disk, independently for each
profile. The settings file is owned and updated by OpenCode; there is no
Little Mester settings command or CLI-setting allowlist.

The runner still points server configuration at root-owned
`/etc/opencode/opencode.json` and overlays the immutable required TUI plugin and
exit-protection keybindings through `OPENCODE_CLI_CONFIG_CONTENT`. It retains
`OPENCODE_DISABLE_PROJECT_CONFIG=1`; the writable global settings path does not
re-enable workspace config. OpenCode's normal global plugin-directory discovery
remains active inside the guest, while workspace/project plugin discovery stays
disabled. Global user plugin discovery is deliberately not disabled: a plugin
under the profile user's global OpenCode plugin directory can execute as that
guest user and access the profile's guest-visible files and assigned workspace.
This remains within the VM boundary; it is not evidence of host-root access or a
reason to treat a profile's guest disk as safe from code the guest user installs.

Little Mester defaults OpenCode's native `terminal.suspend` keybinding to
`none` so Ctrl+Z cannot suspend the remote TUI. The default is added only when
the profile's native `cli.json` has no explicit `keybinds.terminal.suspend`;
users can retain or restore a binding there without changing the protected
exit-confirmation bindings or other settings. Existing profiles receive the
launcher/config-composer asset through the normal qualified profile runtime
update; no separate updater or configuration rewrite is used.

OpenCode's native mouse capture remains enabled by default, preserving clickable
session headers and other mouse-driven TUI interactions. To select transcript
text without disabling those interactions, hold **Shift** while dragging so the
terminal emulator owns the selection, then use the terminal's normal copy
shortcut. Paste with **Ctrl+Shift+V**. Shift-drag is terminal-dependent; no
mouse interception or clipboard bridge is added. An explicit native `mouse`
boolean in `cli.json` remains authoritative, and this default adds no guest
clipboard writes or changes to guest clipboard policy.

The protected launcher uses OpenCode's guest-local managed service and starts a
normal TUI client over the existing SSH PTY. OpenCode owns reconnectable session
state; there is no managed tmux session or status bar. The service remains on
guest loopback and is not exposed through host forwarding.

Profiles created with the retired Little Mester preference helper keep
`~/.local/state/opencode/preferences.json` untouched, but its model/theme values
are not imported automatically. Re-select old preferences in OpenCode if
needed; no migration is claimed.

**Pinned-binary evidence.** Before the change, OpenCode 2.2.5 was launched in a
PTY with the protected `/etc` XDG path. Changing Theme opened **Failed to update
CLI config**, and `/etc/opencode/cli.json` was not created. The regression
`ProjectConfigIsolationTests.test_native_tui_settings_persist_in_user_config_with_protected_exit_plugin`
now changes a setting using a writable user XDG path, verifies a mode-0600
`cli.json` with the setting but without launcher-owned plugins/keybindings, and
confirms the protected exit dialog still opens. This is local pinned-binary
evidence only; it is not guest, hosted, or owner-host acceptance.

The separate `ProjectConfigIsolationTests.test_writable_xdg_config_discovers_and_executes_global_plugin`
probe confirms the global plugin-directory discovery boundary directly: a plugin
placed under the writable profile XDG config directory executes as the guest
user even without an explicit plugin-list entry. This is intentional guest-local
extensibility, not a host isolation guarantee.

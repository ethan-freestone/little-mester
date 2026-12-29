#!/usr/bin/env python3
"""Native MCP settings, trusted runtime, and prerequisite contracts."""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name: str, relative: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


SETTINGS = load("native_mcp_profile_settings", "lib/vm/mcp-profile-settings.py")
CLI_CONFIG = load("native_mcp_cli_config", "lib/vm/opencode-cli-config.py")
SESSION = load("native_mcp_session_contract", "lib/vm/parent-session-contract.py")
HOST_DEPS = load("native_mcp_host_dependencies", "lib/vm/host-dependencies.py")


class NativeMcpSettingsTests(unittest.TestCase):
    def test_disabled_settings_need_no_store(self):
        encoded = SETTINGS.encode_settings(enabled=False)
        self.assertEqual(
            json.loads(encoded),
            {"schema_version": 1, "enabled": False},
        )
        self.assertEqual(SETTINGS.decode_settings(encoded)["enabled"], False)

    def test_enabled_settings_require_an_absolute_normalized_store(self):
        with tempfile.TemporaryDirectory(prefix="native-mcp-store-") as temporary:
            store = pathlib.Path(temporary) / "tickets"
            document = SETTINGS.validate_settings({
                "schema_version": 1,
                "enabled": True,
                "ticket_store": str(store),
            })
            self.assertEqual(document["ticket_store"], str(store))
            self.assertEqual(
                SETTINGS.decode_settings(SETTINGS.encode_settings(
                    enabled=True, ticket_store=str(store))),
                document,
            )

        for path in ("docs/tickets", "/tmp/../tickets", "/tmp/tickets\n", ""):
            with self.subTest(path=path), self.assertRaises(ValueError):
                SETTINGS.validate_settings({
                    "schema_version": 1,
                    "enabled": True,
                    "ticket_store": path,
                })

    def test_protected_launcher_settings_reader_checks_identity_and_enablement(self):
        with tempfile.TemporaryDirectory(prefix="native-mcp-settings-reader-") as temporary:
            path = pathlib.Path(temporary) / "little-mester-mcp.json"
            store = pathlib.Path(temporary) / "tickets"
            path.write_bytes(SETTINGS.encode_settings(enabled=True, ticket_store=str(store)))
            path.chmod(0o600)
            self.assertEqual(
                SETTINGS.assigned_ticket_store(
                    path, expected_uid=os.getuid(), expected_mode=0o600),
                str(store),
            )
            with self.assertRaisesRegex(ValueError, "unsafe metadata"):
                SETTINGS.assigned_ticket_store(
                    path, expected_uid=os.getuid(), expected_mode=0o644)

            path.write_bytes(SETTINGS.encode_settings(enabled=False))
            with self.assertRaisesRegex(ValueError, "disabled"):
                SETTINGS.assigned_ticket_store(
                    path, expected_uid=os.getuid(), expected_mode=0o600)

            target = pathlib.Path(temporary) / "target.json"
            target.write_bytes(SETTINGS.encode_settings(
                enabled=True, ticket_store=str(store)))
            path.unlink()
            path.symlink_to(target)
            with self.assertRaisesRegex(ValueError, "unsafe metadata"):
                SETTINGS.assigned_ticket_store(
                    path, expected_uid=os.getuid(), expected_mode=0o600)

    def test_settings_schema_rejects_ambiguous_or_extra_fields(self):
        cases = (
            {"schema_version": 2, "enabled": False},
            {"schema_version": 1, "enabled": 1},
            {"schema_version": 1, "enabled": False, "ticket_store": "/tmp/tickets"},
            {"schema_version": 1, "enabled": True},
            {"schema_version": 1, "enabled": True, "ticket_store": "/tmp/tickets",
             "workspace": "/workspace"},
        )
        for document in cases:
            with self.subTest(document=document), self.assertRaises(ValueError):
                SETTINGS.validate_settings(document)

    def test_cli_overlay_never_contains_server_configuration(self):
        with tempfile.TemporaryDirectory(prefix="native-mcp-config-") as temporary:
            root = pathlib.Path(temporary)
            user_config = root / "cli.json"
            settings = root / "mcp.json"
            user_config.write_text("{}", encoding="utf-8")

            base = CLI_CONFIG.build_cli_config(user_config=user_config)
            self.assertNotIn("mcp", base)

            absent = CLI_CONFIG.build_server_config(mcp_settings_path=settings)
            settings.write_bytes(SETTINGS.encode_settings(enabled=False))
            disabled = CLI_CONFIG.build_server_config(mcp_settings_path=settings)
            self.assertEqual(absent, disabled)
            server = disabled["mcp"]["servers"]["little-mester"]
            self.assertTrue(server["disabled"])
            self.assertNotIn("enabled", server)

    def test_server_config_uses_only_trusted_v2_server_and_assigned_store(self):
        with tempfile.TemporaryDirectory(prefix="native-mcp-config-") as temporary:
            root = pathlib.Path(temporary)
            settings = root / "mcp.json"
            store = root / "assigned-tickets"
            settings.write_bytes(SETTINGS.encode_settings(
                enabled=True, ticket_store=str(store)))

            config = CLI_CONFIG.build_server_config(mcp_settings_path=settings)
            server = config["mcp"]["servers"]["little-mester"]
            self.assertEqual(server["type"], "local")
            self.assertEqual(server["command"], ["/usr/local/libexec/lm-mcp-server"])
            self.assertEqual(server["cwd"], "/usr/local/libexec")
            self.assertFalse(server["disabled"])
            self.assertNotIn("enabled", server)
            self.assertNotIn("environment", server)
            self.assertNotIn(str(store), json.dumps(config))
            self.assertNotIn("mcpServers", config)

    def test_enabled_invalid_settings_fail_without_a_fallback(self):
        with tempfile.TemporaryDirectory(prefix="native-mcp-config-") as temporary:
            root = pathlib.Path(temporary)
            settings = root / "mcp.json"
            settings.write_text(
                json.dumps({"schema_version": 1, "enabled": True}),
                encoding="utf-8",
            )

            with self.assertRaises(ValueError):
                CLI_CONFIG.build_server_config(mcp_settings_path=settings)

    def test_settings_file_symlink_and_unsafe_metadata_fail_closed(self):
        with tempfile.TemporaryDirectory(prefix="native-mcp-config-") as temporary:
            root = pathlib.Path(temporary)
            settings = root / "mcp.json"
            target = root / "target.json"
            target.write_bytes(SETTINGS.encode_settings(enabled=False))
            settings.symlink_to(target)
            with self.assertRaises(ValueError):
                CLI_CONFIG.build_server_config(mcp_settings_path=settings)

            settings.unlink()
            settings.write_bytes(SETTINGS.encode_settings(enabled=False))
            settings.chmod(0o600)
            with self.assertRaises(ValueError):
                CLI_CONFIG.build_server_config(
                    mcp_settings_path=settings,
                    trusted_mcp_settings=True)

            settings.unlink()
            os.mkfifo(settings, 0o600)
            with self.assertRaisesRegex(ValueError, "unsafe metadata"):
                CLI_CONFIG.build_server_config(mcp_settings_path=settings)

    def test_trusted_runtime_assets_are_in_the_immutable_guest_contract(self):
        assets = SESSION.assets_for_workspace("/workspace")
        bundle = "/usr/local/libexec/little-mester-mcp.cjs"
        launcher = "/usr/local/libexec/lm-mcp-server"
        settings_helper = "/usr/local/libexec/mcp-profile-settings.py"
        self.assertIn(bundle, assets)
        self.assertIn(launcher, assets)
        self.assertIn(settings_helper, assets)
        self.assertEqual(assets[bundle][1], "0644")
        self.assertEqual(assets[launcher][1], "0755")
        self.assertIn(b"/usr/bin/env -i", assets[launcher][0])
        self.assertIn(b"/usr/bin/node", assets[launcher][0])
        self.assertIn(b"mcp-profile-settings.py --ticket-store", assets[launcher][0])
        self.assertIn(b"TICKET_DIR=", assets[launcher][0])
        self.assertNotIn(b"ticket_dir=${TICKET_DIR-}", assets[launcher][0])
        self.assertNotIn(b"NODE_PATH", assets[launcher][0])
        self.assertNotIn(b"NODE_OPTIONS", assets[launcher][0])
        self.assertNotIn(b"/workspace", assets[launcher][0])
        self.assertIn("|| exit 78", SESSION.PROFILE_CLI_CONFIG_SCRIPT)
        self.assertIn("OPENCODE_CONFIG_CONTENT", SESSION.PROFILE_CLI_CONFIG_SCRIPT)
        self.assertIn("OPENCODE_CONFIG_CONTENT", SESSION.OPENCODE_RUNNER.decode("utf-8"))
        self.assertNotIn("/etc/opencode/little-mester-mcp.json",
                         SESSION.ASSETS)

    @unittest.skipUnless(shutil.which("opencode") and shutil.which("node"),
                         "native OpenCode and Node.js are unavailable")
    def test_installed_opencode_server_config_consumes_native_mcp_registration(self):
        bundle = ROOT / "lib/vm/little-mester-mcp.cjs"
        if not bundle.is_file():
            self.skipTest("compiled native MCP bundle is unavailable")
        with tempfile.TemporaryDirectory(prefix="native-mcp-opencode-smoke-") as temporary:
            root = pathlib.Path(temporary)
            store = root / "tickets"
            store.mkdir(mode=0o700)
            (store / "_index.json").write_text(
                json.dumps({"schemaVersion": 1, "next_number": 1, "entries": [],
                            "updated_at": "2026-12-29T00:00:00.000Z"}),
                encoding="utf-8")
            settings = root / "mcp-settings.json"
            settings.write_bytes(SETTINGS.encode_settings(
                enabled=True, ticket_store=str(store)))
            config = CLI_CONFIG.build_server_config(mcp_settings_path=settings)
            server = config["mcp"]["servers"]["little-mester"]
            self.assertFalse(server["disabled"])
            server["command"] = [shutil.which("node"), str(bundle)]
            server["cwd"] = str(ROOT)
            server["environment"] = {"TICKET_DIR": str(store)}
            environment = {
                "HOME": str(root),
                "PATH": "/usr/local/bin:/usr/bin:/bin",
                "XDG_CONFIG_HOME": str(root / "config"),
                "XDG_DATA_HOME": str(root / "data"),
                "XDG_STATE_HOME": str(root / "state"),
                "OPENCODE_CONFIG_CONTENT": json.dumps(config, separators=(",", ":")),
                "OPENCODE_DISABLE_PROJECT_CONFIG": "1",
                "OPENCODE_DISABLE_AUTOUPDATE": "1",
                "OPENCODE_DISABLE_TELEMETRY": "1",
                "OPENCODE_DISABLE_SHARE": "1",
            }
            result = subprocess.run(
                [shutil.which("opencode"), "--standalone", "--print-logs", "run",
                 "--model", "unknown/native-mcp-smoke-provider", "probe"],
                cwd=root, env=environment, capture_output=True, text=True, timeout=30)
            combined = result.stdout + result.stderr
            self.assertIn('message="mcp connected" server=little-mester', combined)
            self.assertIn("Model unavailable", combined)
            self.assertEqual(
                [path.name for path in store.glob("ticket-*.json")], [])

    @unittest.skipUnless(shutil.which("opencode"), "native OpenCode is unavailable")
    def test_opencode_does_not_launch_absent_or_explicitly_disabled_mcp(self):
        with tempfile.TemporaryDirectory(prefix="native-mcp-opencode-disabled-") as temporary:
            root = pathlib.Path(temporary)
            marker = root / "launcher-was-started"
            launcher = root / "marker-launcher"
            launcher.write_text(
                f"#!/bin/sh\n/usr/bin/touch -- '{marker}'\nexit 78\n",
                encoding="utf-8",
            )
            launcher.chmod(0o700)

            def run(config, directory):
                environment = {
                    "HOME": str(directory),
                    "PATH": "/usr/local/bin:/usr/bin:/bin",
                    "XDG_CONFIG_HOME": str(directory / "config"),
                    "XDG_DATA_HOME": str(directory / "data"),
                    "XDG_STATE_HOME": str(directory / "state"),
                    "OPENCODE_CONFIG_CONTENT": json.dumps(config, separators=(",", ":")),
                    "OPENCODE_DISABLE_PROJECT_CONFIG": "1",
                    "OPENCODE_DISABLE_AUTOUPDATE": "1",
                    "OPENCODE_DISABLE_TELEMETRY": "1",
                    "OPENCODE_DISABLE_SHARE": "1",
                }
                return subprocess.run(
                    [shutil.which("opencode"), "--standalone", "--print-logs", "run",
                     "--model", "unknown/native-mcp-disabled-provider", "probe"],
                    cwd=directory,
                    env=environment,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )

            with (mock.patch.object(CLI_CONFIG, "MCP_LAUNCHER", str(launcher)),
                  mock.patch.object(CLI_CONFIG, "MCP_WORKING_DIRECTORY", str(root))):
                absent_dir = root / "absent"
                absent_dir.mkdir()
                absent_settings = absent_dir / "missing-settings.json"
                absent_config = CLI_CONFIG.build_server_config(
                    mcp_settings_path=absent_settings)
                self.assertTrue(
                    absent_config["mcp"]["servers"]["little-mester"]["disabled"])
                absent_result = run(absent_config, absent_dir)
                absent_logs = absent_result.stdout + absent_result.stderr
                self.assertFalse(marker.exists(), absent_logs)
                self.assertNotIn("server=little-mester", absent_logs)
                self.assertIn("Model unavailable", absent_logs)

                disabled_dir = root / "disabled"
                disabled_dir.mkdir()
                disabled_settings = disabled_dir / "mcp-settings.json"
                disabled_settings.write_bytes(SETTINGS.encode_settings(enabled=False))
                disabled_config = CLI_CONFIG.build_server_config(
                    mcp_settings_path=disabled_settings)
                self.assertEqual(absent_config, disabled_config)
                disabled_result = run(disabled_config, disabled_dir)
                disabled_logs = disabled_result.stdout + disabled_result.stderr
                self.assertFalse(marker.exists(), disabled_logs)
                self.assertNotIn("server=little-mester", disabled_logs)
                self.assertIn("Model unavailable", disabled_logs)

    @unittest.skipUnless(shutil.which("opencode") and shutil.which("node"),
                         "native OpenCode and Node.js are unavailable")
    def test_opencode_enabled_invalid_store_fails_without_fallback(self):
        bundle = ROOT / "lib/vm/little-mester-mcp.cjs"
        if not bundle.is_file():
            self.skipTest("compiled native MCP bundle is unavailable")
        with tempfile.TemporaryDirectory(prefix="native-mcp-opencode-invalid-") as temporary:
            root = pathlib.Path(temporary)
            workspace = root / "workspace"
            workspace.mkdir()
            missing_store = root / "assigned-store-missing"
            settings = root / "mcp-settings.json"
            settings.write_bytes(SETTINGS.encode_settings(
                enabled=True, ticket_store=str(missing_store)))
            config = CLI_CONFIG.build_server_config(mcp_settings_path=settings)
            server = config["mcp"]["servers"]["little-mester"]
            self.assertFalse(server["disabled"])
            server["command"] = [shutil.which("node"), str(bundle)]
            server["cwd"] = str(workspace)
            server["environment"] = {"TICKET_DIR": str(missing_store)}
            environment = {
                "HOME": str(root),
                "PATH": "/usr/local/bin:/usr/bin:/bin",
                "XDG_CONFIG_HOME": str(root / "config"),
                "XDG_DATA_HOME": str(root / "data"),
                "XDG_STATE_HOME": str(root / "state"),
                "OPENCODE_CONFIG_CONTENT": json.dumps(config, separators=(",", ":")),
                "OPENCODE_DISABLE_PROJECT_CONFIG": "1",
                "OPENCODE_DISABLE_AUTOUPDATE": "1",
                "OPENCODE_DISABLE_TELEMETRY": "1",
                "OPENCODE_DISABLE_SHARE": "1",
            }
            result = subprocess.run(
                [shutil.which("opencode"), "--standalone", "--print-logs", "run",
                 "--model", "unknown/native-mcp-invalid-provider", "probe"],
                cwd=workspace,
                env=environment,
                capture_output=True,
                text=True,
                timeout=30,
            )
            combined = result.stdout + result.stderr
            self.assertIn('message="mcp connect failed" server=little-mester', combined)
            self.assertIn("assigned ticket store is unavailable", combined)
            self.assertFalse(missing_store.exists())
            self.assertFalse((workspace / "docs" / "tickets").exists())

    def test_development_dependencies_are_distinct_and_exposed(self):
        self.assertIn("development", HOST_DEPS.REQUIREMENTS)
        development = {item.name for item in HOST_DEPS.REQUIREMENTS["development"]}
        self.assertTrue({"Bats", "ShellCheck", "Node.js 20 or newer", "npm"} <= development)
        for scope in ("production", "profile-update", "acceptance", "system-install",
                      "ci", "ci-tools"):
            scope_names = {item.name for item in HOST_DEPS.REQUIREMENTS[scope]}
            self.assertTrue(development.isdisjoint(scope_names), scope)
        lab = (ROOT / "lab").read_text(encoding="utf-8")
        self.assertIn("prepare-dependencies [production|development|", lab)

    def test_owner_runbook_records_historical_failure_and_candidate_resume(self):
        runbook = (ROOT / "docs/workflows/native-mcp-prerequisite.md").read_text(
            encoding="utf-8")
        _, setup = runbook.split("### 1. Pin the source and prepare the host", 1)
        setup, baseline = setup.split("### 2. Install an isolated profile", 1)
        for check in (
            'cd /path/to/little-mester || {',
            'CANDIDATE_HEAD="$(git rev-parse --verify',
            'test "$CANDIDATE_HEAD" = "$CANDIDATE_SHA" || {',
            'WORKTREE_STATUS="$(git status --porcelain)" || {',
            'test -z "$WORKTREE_STATUS" || {',
            'git cat-file -e "${BASELINE_SHA}^{commit}" || {',
            'git cat-file -e "${IMPLEMENTATION_SHA}^{commit}" || {',
            './lab vm prepare-dependencies acceptance || {',
            './lab vm prepare-dependencies profile-update || {',
            "NODE_OPTIONS_SENTINEL_STATE=absent",
            "WORKSPACE_MARKER_STATE=absent",
            "already enrolled and its helper was already updated",
        ):
            self.assertIn(check, setup)
        first_host_change = setup.index("./lab vm prepare-dependencies acceptance")
        for marker in (
            'test "$CANDIDATE_HEAD" = "$CANDIDATE_SHA" || {',
            'test -z "$WORKTREE_STATUS" || {',
            'git cat-file -e "${BASELINE_SHA}^{commit}" || {',
            'git cat-file -e "${IMPLEMENTATION_SHA}^{commit}" || {',
        ):
            self.assertLess(setup.index(marker), first_host_change)
        self.assertLess(
            setup.index("documented first-use `./lab vm bootstrap` route"),
            setup.index("./lab vm profiles list"),
        )
        self.assertLess(
            setup.index("update only the\nhelper with `./lab vm control update`"),
            setup.index("./lab vm profiles list"),
        )
        baseline, transition = baseline.split(
            "### 3. Upgrade to the MCP-capable runtime", 1)
        transition, exercise = transition.split(
            "### 4. Exercise native MCP", 1)
        exercise, persistence = exercise.split(
            "### 5. Verify the candidate SHA", 1)

        self.assertNotIn("profile mcp", baseline)
        implementation_update = transition.index(
            '--sha "$IMPLEMENTATION_SHA" update')
        historical_failure = transition.index("historical **FAIL**")
        resume = transition.split(
            "#### Continue on the corrected candidate after the implementation-SHA failure",
            1)[1]
        candidate_update = resume.index('--sha "$CANDIDATE_SHA" update')
        absent_candidate = resume.index(
            'pathlib.Path("/etc/opencode/little-mester-mcp.json").exists()',
            candidate_update,
        )
        disabled_setting = resume.index("profile mcp disable")
        self.assertLess(implementation_update, historical_failure)
        self.assertLess(historical_failure, candidate_update)
        self.assertLess(candidate_update, absent_candidate)
        self.assertLess(absent_candidate, disabled_setting)
        self.assertIn("PROFILE=native-mcp-accept", resume)
        self.assertIn("MCP_ACCEPTANCE_SHA=\"$CANDIDATE_SHA\"", resume)
        self.assertIn("WORKSPACE='/absolute/path/to/the-existing-private-workspace'", resume)
        self.assertIn("do not rerun baseline", resume)
        self.assertIn("do not", resume)
        self.assertIn("does not reveal the host path", resume)
        self.assertIn("below—not `profiles show`—proves which host path is attached", resume)
        self.assertIn("WORKSPACE_MARKER_STATE=present", resume)
        self.assertIn("WORKSPACE_MARKER_NONCE", resume)
        self.assertIn("host workspace path retained from the owner shell", resume)
        self.assertNotIn('--dir "$WORKSPACE"', resume)
        self.assertNotIn('--sha "$BASELINE_SHA" install', resume)
        self.assertIn("OpenCode\nis usable", resume)
        self.assertIn("/etc/opencode/little-mester-mcp.json", resume)
        self.assertIn('profile mcp enable "$PROFILE" --ticket-store "$TICKET_STORE"', transition)
        self.assertIn("uniquely named disposable", exercise)
        self.assertIn('"method":"tools/list"', exercise)
        self.assertIn('python3 - "$MCP_PROBE_OUTPUT" <<\'PY\' || exit 1', exercise)
        self.assertIn('message.get("id")', exercise)
        self.assertIn('"mester_tickets_create"', exercise)
        self.assertIn('"mester_tickets_update"', exercise)
        self.assertIn('"id":3,"method":"tools/call"', exercise)
        self.assertIn('"ticket_dir":"/workspace"', exercise)
        self.assertIn('"id":4,"method":"tools/call"', exercise)
        self.assertIn('search_content.get("count") != 0', exercise)
        self.assertIn('search_result.get("isError") is True', exercise)
        self.assertIn('"name":"mester_tickets_search"', exercise)
        self.assertIn("initialize the assigned index", exercise)
        self.assertIn("snapshot_assigned_ticket_store", exercise)
        self.assertIn('MCP_STORE_BEFORE" = "$MCP_STORE_AFTER"', exercise)
        self.assertIn("observed_names != expected_names", exercise)
        self.assertIn('getattr(os, "O_NOFOLLOW", 0)', exercise)
        self.assertIn("preload_state", exercise)
        self.assertIn("identity_state", exercise)
        self.assertIn("bytes(data) != contents", exercise)
        self.assertIn("an absent workspace sentinel unexpectedly exists", exercise)
        self.assertIn("an expected workspace sentinel changed", exercise)
        self.assertIn("assert_node_options_marker_absent || exit 1", exercise)
        self.assertIn("assert_workspace_has_only_known_sentinels || exit 1", exercise)
        self.assertIn("assert_ticket_state_in_assigned_store", exercise)
        self.assertIn("assert_protected_ticket_store_is", exercise)
        self.assertIn("assert_guest_path_absent", exercise)
        self.assertIn("confirm_invalid_store_tui", exercise)
        self.assertIn("FAIL_CLOSED_CONFIRMED", exercise)
        self.assertIn("create_node_options_sentinel", exercise)
        self.assertIn("os.O_EXCL", exercise)
        self.assertIn("/usr/local/libexec/mcp-profile-settings.py --ticket-store", exercise)
        self.assertIn("active", exercise)
        self.assertIn("ACTIVE_TUI_TITLE", exercise)
        self.assertIn('PROBE_SHA="$CANDIDATE_SHA"', exercise)
        self.assertIn('snapshot_assigned_ticket_store "$1" "$2" >/dev/null', exercise)
        self.assertIn(
            'exec -- /usr/bin/python3 - "$TICKET_STORE" "$@" <<\'PY\'', exercise)
        first_workspace_call = exercise.index("assert_node_options_marker_absent || exit 1")
        setup_block_start = exercise.rfind("```sh\n", 0, first_workspace_call)
        setup_block_end = exercise.index("\n```", first_workspace_call)
        setup_block = exercise[setup_block_start:setup_block_end]
        for helper_name, call_text in (
            ("assert_node_options_marker_absent", "assert_node_options_marker_absent || exit 1"),
            ("assert_workspace_has_only_known_sentinels",
             "assert_workspace_has_only_known_sentinels || exit 1"),
            ("create_node_options_sentinel", "create_node_options_sentinel || {"),
        ):
            self.assertIn(f"{helper_name}() {{", setup_block)
            self.assertLess(
                setup_block.index(f"{helper_name}() {{"),
                setup_block.index(call_text),
                helper_name,
            )
        invalid_store = exercise.split(
            'INVALID_STORE="${TICKET_STORE}-${CANDIDATE_SHA}-missing"', 1)[1]
        self.assertIn(
            'profile mcp enable "$PROFILE" --ticket-store "$INVALID_STORE" || {',
            invalid_store,
        )
        self.assertGreaterEqual(
            invalid_store.count('assert_guest_path_absent "$INVALID_STORE" || exit 1'), 2)
        self.assertGreaterEqual(
            invalid_store.count('assert_protected_ticket_store_is "$INVALID_STORE" || exit 1'),
            2,
        )
        invalid_tui = invalid_store.index('confirm_invalid_store_tui "candidate-SHA" || exit 1')
        self.assertLess(
            invalid_store.index('assert_protected_ticket_store_is "$INVALID_STORE" || exit 1'),
            invalid_tui,
        )
        self.assertLess(
            invalid_tui,
            invalid_store.index(
                'assert_protected_ticket_store_is "$INVALID_STORE" || exit 1', invalid_tui + 1),
        )
        self.assertLess(
            invalid_store.index(
                'assert_protected_ticket_store_is "$INVALID_STORE" || exit 1', invalid_tui + 1),
            invalid_store.index(
                'profile mcp enable "$PROFILE" --ticket-store "$TICKET_STORE"'),
        )
        self.assertIn("protected guest MCP setting", transition)
        self.assertNotIn('--sha "$CANDIDATE_SHA" update', persistence)
        self.assertIn("Do not claim that persistence check passed.", persistence)
        self.assertIn("distinct-SHA update-persistence check `BLOCKED`", persistence)
        self.assertIn("repeat both launcher-isolation checks from Step 4", persistence)
        self.assertIn("create_node_options_sentinel", persistence)
        self.assertIn("assert_workspace_has_only_known_sentinels || exit 1", persistence)
        self.assertIn("second uniquely named disposable ticket", persistence)
        self.assertIn("CANDIDATE_TUI_TITLE", persistence)
        self.assertIn("assert_ticket_state_in_assigned_store \"$CANDIDATE_TUI_TITLE\" active", persistence)
        self.assertIn("assert_workspace_has_only_known_sentinels || exit 1", persistence)
        self.assertIn("actual MCP error response", persistence)
        self.assertIn('PROBE_SHA="$CANDIDATE_SHA"', persistence)
        self.assertIn("workspace marker still has the exact host-created value", persistence)
        self.assertIn("protected JSON is exactly", persistence)
        self.assertIn("/usr/bin/stat -c '%u:%a'", persistence)
        self.assertIn("Test fail-closed behavior on the candidate SHA", persistence)
        invalid_candidate = persistence.split(
            'INVALID_CANDIDATE_STORE="${TICKET_STORE}-candidate-missing"', 1)[1]
        self.assertIn(
            'profile mcp enable "$PROFILE" --ticket-store "$INVALID_CANDIDATE_STORE" || {',
            invalid_candidate,
        )
        self.assertGreaterEqual(
            invalid_candidate.count(
                'assert_guest_path_absent "$INVALID_CANDIDATE_STORE" || exit 1'), 2)
        self.assertGreaterEqual(
            invalid_candidate.count(
                'assert_protected_ticket_store_is "$INVALID_CANDIDATE_STORE" || exit 1'),
            2,
        )
        invalid_candidate_tui = invalid_candidate.index(
            'confirm_invalid_store_tui "candidate-SHA" || exit 1')
        self.assertLess(
            invalid_candidate.index(
                'assert_protected_ticket_store_is "$INVALID_CANDIDATE_STORE" || exit 1'),
            invalid_candidate_tui,
        )
        self.assertLess(
            invalid_candidate_tui,
            invalid_candidate.index(
                'assert_protected_ticket_store_is "$INVALID_CANDIDATE_STORE" || exit 1',
                invalid_candidate_tui + 1,
            ),
        )
        self.assertLess(
            invalid_candidate.index(
                'assert_protected_ticket_store_is "$INVALID_CANDIDATE_STORE" || exit 1',
                invalid_candidate_tui + 1,
            ),
            invalid_candidate.index(
                'profile mcp enable "$PROFILE" --ticket-store "$TICKET_STORE"'),
        )
        self.assertIn("assert_workspace_has_only_known_sentinels || exit 1", invalid_candidate)
        self.assertIn("test explicit disabled/no-store behavior", persistence)
        self.assertIn(
            "candidate_sha_profile_update_settings_workspace_ticket_persistence", runbook)
        self.assertIn("candidate_sha_no_settings_startup", runbook)
        self.assertIn("candidate_sha_ticket_create_read_update", persistence)
        self.assertIn("candidate_sha_invalid_store_fail_closed", persistence)
        self.assertIn("candidate_sha_disabled_no_store", persistence)
        self.assertIn("candidate_sha_protected_settings_enabled_assignment", persistence)
        self.assertIn("candidate_sha_store_path_override_rejected_no_write", persistence)
        self.assertIn("candidate_sha_workspace_marker_persisted", persistence)
        self.assertIn("implementation_sha_protected_settings_enabled_assignment", persistence)
        self.assertIn("implementation_sha_store_path_override_rejected_no_write", persistence)
        self.assertIn("./lab vm prepare-dependencies development", persistence)
        self.assertIn("gh-actions-evidence.py", persistence)
        self.assertIn("native-mcp-checks.txt", persistence)

    def test_owner_runbook_workspace_identity_failure_blocks_candidate_update(self):
        runbook = (ROOT / "docs/workflows/native-mcp-prerequisite.md").read_text(
            encoding="utf-8")
        resume = runbook.split(
            "#### Continue on the corrected candidate after the implementation-SHA failure",
            1)[1].split("### 4. Exercise native MCP", 1)[0]
        marker_guard_anchor = '  "$WORKSPACE_MARKER_VALUE" || {'
        self.assertEqual(resume.count(marker_guard_anchor), 3)
        marker_guard_positions = []
        offset = 0
        while True:
            match_position = resume.find(marker_guard_anchor, offset)
            if match_position < 0:
                break
            guard_start = match_position + len('  "$WORKSPACE_MARKER_VALUE" ')
            guard_end = resume.index("\n}", guard_start)
            guard = resume[guard_start:guard_end + 2]
            self.assertIn("exit 1", guard)
            marker_guard_positions.append(guard_start)
            offset = guard_end + 2

        candidate_update = resume.index('--sha "$CANDIDATE_SHA" update')
        self.assertLess(marker_guard_positions[0], candidate_update)
        self.assertLess(candidate_update, marker_guard_positions[1])
        self.assertLess(marker_guard_positions[1], marker_guard_positions[2])
        settings_guard_start = resume.index("exists()' || {")
        settings_guard_end = resume.index("\n}", settings_guard_start)
        self.assertIn("exit 1", resume[settings_guard_start:settings_guard_end])
        self.assertGreater(settings_guard_start, candidate_update)
        self.assertLess(settings_guard_start, marker_guard_positions[1])

        runbook = (ROOT / "docs/workflows/native-mcp-prerequisite.md").read_text(
            encoding="utf-8")
        guarded_marker = '  "$WORKSPACE_MARKER_VALUE" || {'
        self.assertEqual(runbook.count(guarded_marker), 7)
        marker_offsets = []
        offset = 0
        while True:
            match_position = runbook.find(guarded_marker, offset)
            if match_position < 0:
                break
            guard_start = match_position + len('  "$WORKSPACE_MARKER_VALUE" ')
            guard_end = runbook.index("\n}", guard_start)
            self.assertIn("exit 1", runbook[guard_start:guard_end])
            marker_offsets.append(match_position)
            offset = guard_end + 2
        self.assertEqual(len(marker_offsets), 7)

        marker_block = resume.split("Start without `--dir`", 1)[1]
        marker_block = marker_block.split("```sh\n", 1)[1].split("\n```", 1)[0]
        with tempfile.TemporaryDirectory(prefix="native-mcp-runbook-guard-") as temporary:
            root = pathlib.Path(temporary)
            call_log = root / "lab-calls"
            lab = root / "lab"
            lab.write_text(
                "#!/bin/sh\n"
                "printf '%s\\n' \"$*\" >> \"$LAB_CALL_LOG\"\n"
                "case \"$*\" in\n"
                "  *'exec --'*) exit 1 ;;\n"
                "  *update*) printf '%s\\n' UPDATE_RAN >> \"$LAB_CALL_LOG\" ;;\n"
                "esac\n"
                "exit 0\n",
                encoding="utf-8",
            )
            lab.chmod(0o700)
            environment = os.environ.copy()
            environment.update({
                "LAB_CALL_LOG": str(call_log),
                "PROFILE": "native-mcp-accept",
                "CANDIDATE_SHA": "c" * 40,
                "WORKSPACE_MARKER_VALUE": "workspace-marker-test-nonce",
            })
            result = subprocess.run(
                ["bash", "-c", marker_block],
                cwd=root,
                env=environment,
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn(
                "The guest workspace does not match the saved host path; stopping before update.",
                result.stderr,
            )
            calls = call_log.read_text(encoding="utf-8")
            self.assertIn("exec --", calls)
            self.assertNotIn("UPDATE_RAN", calls)

    def test_owner_runbook_mcp_probe_accepts_sdk_response_field_order(self):
        runbook = (ROOT / "docs/workflows/native-mcp-prerequisite.md").read_text(
            encoding="utf-8")
        marker = 'python3 - "$MCP_PROBE_OUTPUT" <<\'PY\' || exit 1\n'
        self.assertIn(marker, runbook)
        probe = runbook.split(marker, 1)[1].split("\nPY", 1)[0]
        messages = [
            {
                "result": {"protocolVersion": "2024-11-05"},
                "jsonrpc": "2.0",
                "id": 1,
            },
            {
                "result": {
                    "tools": [
                        {"name": "mester_tickets_create"},
                        {"name": "mester_tickets_get"},
                        {"name": "mester_tickets_list"},
                        {"name": "mester_tickets_update"},
                    ],
                },
                "jsonrpc": "2.0",
                "id": 2,
            },
            {
                "error": {"code": -32602, "message": "Invalid tool arguments"},
                "jsonrpc": "2.0",
                "id": 3,
            },
            {
                "result": {
                    "structuredContent": {"tickets": [], "count": 0},
                },
                "jsonrpc": "2.0",
                "id": 4,
            },
        ]
        output = "\n".join(json.dumps(message) for message in messages)
        result = subprocess.run([sys.executable, "-c", probe, output],
                                capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)

        errored_search = list(messages)
        errored_search[-1] = {
            "jsonrpc": "2.0",
            "id": 4,
            "result": {
                "isError": True,
                "structuredContent": {"tickets": [], "count": 0},
            },
        }
        rejected = subprocess.run(
            [sys.executable, "-c", probe,
             "\n".join(json.dumps(message) for message in errored_search)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(rejected.returncode, 0)

    def test_owner_runbook_store_snapshot_detects_entry_and_content_changes(self):
        runbook = (ROOT / "docs/workflows/native-mcp-prerequisite.md").read_text(
            encoding="utf-8")
        snapshot_function = runbook.split("snapshot_assigned_ticket_store() {", 1)[1]
        marker = '  ./lab vm --profile "$PROFILE" exec -- /usr/bin/python3 - "$TICKET_STORE" "$@" <<\'PY\'\n'
        self.assertIn(marker, snapshot_function)
        snapshot = snapshot_function.split(marker, 1)[1].split("\nPY", 1)[0]
        with tempfile.TemporaryDirectory(prefix="native-mcp-store-snapshot-") as temporary:
            store = pathlib.Path(temporary) / "tickets"
            store.mkdir(mode=0o700)
            ticket = store / "ticket-001.json"
            ticket.write_text('{"title":"private ticket contents"}\n', encoding="utf-8")

            def capture(source=snapshot):
                return subprocess.run(
                    [sys.executable, "-c", source, str(store)],
                    capture_output=True,
                    text=True,
                    check=False,
                )

            before = capture()
            self.assertEqual(before.returncode, 0, before.stderr)
            self.assertNotIn("private ticket contents", before.stdout)
            ticket.write_text('{"title":"changed ticket contents"}\n', encoding="utf-8")
            changed_contents = capture()
            self.assertEqual(changed_contents.returncode, 0, changed_contents.stderr)
            self.assertNotEqual(before.stdout, changed_contents.stdout)

            (store / "_index.json").write_text("{}\n", encoding="utf-8")
            changed_entries = capture()
            self.assertEqual(changed_entries.returncode, 0, changed_entries.stderr)
            self.assertNotEqual(changed_contents.stdout, changed_entries.stdout)

            entry_limited_source = snapshot.replace("MAX_ENTRIES = 4096", "MAX_ENTRIES = 1")
            self.assertNotEqual(entry_limited_source, snapshot)
            entry_limited = capture(entry_limited_source)
            self.assertNotEqual(entry_limited.returncode, 0)
            self.assertIn("entry bound", entry_limited.stderr)

            byte_limited_source = snapshot.replace(
                "MAX_TOTAL_BYTES = 33554432", "MAX_TOTAL_BYTES = 5")
            self.assertNotEqual(byte_limited_source, snapshot)
            byte_limited = capture(byte_limited_source)
            self.assertNotEqual(byte_limited.returncode, 0)
            self.assertIn("byte bound", byte_limited.stderr)

            bounded_store = pathlib.Path(temporary) / "bounded-store"
            bounded_store.mkdir(mode=0o700)
            (bounded_store / "bounded.bin").write_bytes(b"12345")
            tracked_source = snapshot.replace(
                "MAX_TOTAL_BYTES = 33554432", "MAX_TOTAL_BYTES = 5")
            tracked_source = tracked_source.replace(
                "root = pathlib.Path(sys.argv[1])",
                """_read_requested = 0
_original_os_read = os.read
def _bounded_os_read(fd, size):
    global _read_requested
    _read_requested += size
    if _read_requested > 5:
        raise SystemExit("snapshot requested too many bytes")
    return _original_os_read(fd, size)
os.read = _bounded_os_read

root = pathlib.Path(sys.argv[1])""",
            )
            tracked = subprocess.run(
                [sys.executable, "-c", tracked_source, str(bounded_store)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(tracked.returncode, 0, tracked.stderr)

            (store / "unsafe-link").symlink_to(ticket)
            unsafe = capture()
            self.assertNotEqual(unsafe.returncode, 0)

    def test_owner_runbook_snapshot_uses_stdin_below_guest_argv_limit(self):
        runbook = (ROOT / "docs/workflows/native-mcp-prerequisite.md").read_text(
            encoding="utf-8")
        function_start = runbook.index("snapshot_assigned_ticket_store() {")
        function_end = runbook.index("\n}\n", function_start) + 2
        function = runbook[function_start:function_end]

        with tempfile.TemporaryDirectory(prefix="native-mcp-snapshot-cli-bound-") as temporary:
            root = pathlib.Path(temporary)
            store = root / "tickets"
            store.mkdir(mode=0o700)
            title = "native-mcp-snapshot-stdin-fixture"
            (store / "ticket-001.json").write_text(
                json.dumps({"title": title, "status": "active"}), encoding="utf-8")
            fake_lab = root / "lab"
            fake_lab.write_text(
                """#!/usr/bin/python3
import os
import sys

argv = sys.argv[1:]
if argv[:5] != ["vm", "--profile", "fixture", "exec", "--"]:
    raise SystemExit("unexpected fake lab command")
command = argv[5:]
if sum(len(argument.encode("utf-8")) for argument in command) > 4096:
    raise SystemExit("guest exec argv exceeds its fixed byte bound")
if command[:2] != ["/usr/bin/python3", "-"]:
    raise SystemExit("snapshot script was not sent on guest stdin")
os.execv(command[0], command)
""",
                encoding="utf-8",
            )
            fake_lab.chmod(0o700)
            script = (
                function + '\nPROFILE=fixture; TICKET_STORE="$1"; '
                'snapshot_assigned_ticket_store "$2" "active"'
            )
            result = subprocess.run(
                ["bash", "-c", script, "bash", str(store), title],
                cwd=root,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn(title, result.stdout + result.stderr)

    def test_owner_runbook_workspace_probe_finds_nested_store_data(self):
        runbook = (ROOT / "docs/workflows/native-mcp-prerequisite.md").read_text(
            encoding="utf-8")
        helper_marker = "assert_workspace_has_only_known_sentinels() {"
        marker_helper = "assert_node_options_marker_absent() {"
        self.assertIn(helper_marker, runbook)
        self.assertIn(marker_helper, runbook)
        helper_start = runbook.index(helper_marker)
        helper_end = runbook.index("\n}\n", helper_start) + 2
        marker_start = runbook.index(marker_helper)
        marker_end = runbook.index("\n}\n", marker_start) + 2
        workspace_helper = runbook[helper_start:helper_end]
        marker_function = runbook[marker_start:marker_end]

        def run_helpers(workspace, preload_state="present", identity_state="present",
                        identity_value="native-mcp-workspace-fixture"):
            script = (
                f"{marker_function}\n{workspace_helper}\n"
                'WORKSPACE="$1"; NODE_OPTIONS_SENTINEL_STATE="$2"; '
                'WORKSPACE_MARKER_STATE="$3"; WORKSPACE_MARKER_VALUE="$4"; '
                'assert_node_options_marker_absent && '
                "assert_workspace_has_only_known_sentinels"
            )
            return subprocess.run(
                ["bash", "-c", script, "bash", str(workspace), preload_state,
                 identity_state, identity_value],
                capture_output=True,
                text=True,
                check=False,
            )

        with tempfile.TemporaryDirectory(prefix="native-mcp-workspace-scan-") as temporary:
            workspace = pathlib.Path(temporary)
            preload = workspace / ".native-mcp-node-options-sentinel.cjs"
            identity = workspace / ".native-mcp-workspace-identity"
            preload_contents = (
                'require("node:fs").writeFileSync("/workspace/.native-mcp-node-options-ran", "ran");\n'
            )
            identity_value = "native-mcp-workspace-fixture"
            preload.write_text(preload_contents, encoding="utf-8")
            identity.write_text(identity_value + "\n", encoding="utf-8")

            clean = run_helpers(workspace)
            self.assertEqual(clean.returncode, 0, clean.stderr)
            self.assertEqual(clean.stdout, "")

            identity.write_text("changed identity\n", encoding="utf-8")
            changed_identity = run_helpers(workspace)
            self.assertNotEqual(changed_identity.returncode, 0)
            identity.write_text(identity_value + "\n", encoding="utf-8")

            identity.unlink()
            missing_identity = run_helpers(workspace)
            self.assertNotEqual(missing_identity.returncode, 0)
            identity.write_text(identity_value + "\n", encoding="utf-8")
            unexpected_identity = run_helpers(workspace, identity_state="absent")
            self.assertNotEqual(unexpected_identity.returncode, 0)
            missing_preload = run_helpers(workspace, preload_state="absent")
            self.assertNotEqual(missing_preload.returncode, 0)

            outside = pathlib.Path(temporary) / "outside-sentinel"
            outside.write_text(preload_contents, encoding="utf-8")
            preload.unlink()
            preload.symlink_to(outside)
            unsafe_preload = run_helpers(workspace)
            self.assertNotEqual(unsafe_preload.returncode, 0)
            preload.unlink()
            preload.mkdir()
            unsafe_preload_directory = run_helpers(workspace)
            self.assertNotEqual(unsafe_preload_directory.returncode, 0)
            preload.rmdir()
            preload.write_text(preload_contents, encoding="utf-8")

            outside_identity = pathlib.Path(temporary) / "outside-identity"
            outside_identity.write_text(identity_value + "\n", encoding="utf-8")
            identity.unlink()
            identity.symlink_to(outside_identity)
            unsafe_identity = run_helpers(workspace)
            self.assertNotEqual(unsafe_identity.returncode, 0)
            identity.unlink()
            identity.mkdir()
            unsafe_identity_directory = run_helpers(workspace)
            self.assertNotEqual(unsafe_identity_directory.returncode, 0)
            identity.rmdir()
            identity.write_text(identity_value + "\n", encoding="utf-8")

            nested_store = workspace / "docs" / "tickets"
            nested_store.mkdir(parents=True)
            index = nested_store / "_index.json"
            index.write_text("{}\n", encoding="utf-8")
            detected_index = run_helpers(workspace)
            self.assertNotEqual(detected_index.returncode, 0)
            index.unlink()
            index.mkdir()
            detected_directory = run_helpers(workspace)
            self.assertNotEqual(detected_directory.returncode, 0)
            index.rmdir()
            temporary_write = nested_store / "._index.json.123.tmp"
            temporary_write.write_text("partial write\n", encoding="utf-8")
            detected_temporary = run_helpers(workspace)
            self.assertNotEqual(detected_temporary.returncode, 0)
            shutil.rmtree(workspace / "docs")

            # The marker alone must fail, without any other unexpected entry.
            marker = workspace / ".native-mcp-node-options-ran"
            marker.write_text("ran\n", encoding="utf-8")
            detected_marker = run_helpers(workspace)
            self.assertNotEqual(detected_marker.returncode, 0)

    def test_owner_runbook_preload_creation_is_no_follow_and_no_clobber(self):
        runbook = (ROOT / "docs/workflows/native-mcp-prerequisite.md").read_text(
            encoding="utf-8")
        helper_marker = "create_node_options_sentinel() {"
        start = runbook.index(helper_marker)
        end = runbook.index("\n}\n", start) + 2
        function = runbook[start:end]
        script = function + '\nWORKSPACE="$1"; create_node_options_sentinel'

        with tempfile.TemporaryDirectory(prefix="native-mcp-preload-create-") as temporary:
            root = pathlib.Path(temporary)
            workspace = root / "workspace"
            workspace.mkdir(mode=0o700)
            sentinel = workspace / ".native-mcp-node-options-sentinel.cjs"
            outside = root / "outside-sentinel"
            outside.write_text("must remain unchanged\n", encoding="utf-8")
            sentinel.symlink_to(outside)

            def create():
                return subprocess.run(
                    ["bash", "-c", script, "bash", str(workspace)],
                    capture_output=True,
                    text=True,
                    check=False,
                )

            rejected_link = create()
            self.assertNotEqual(rejected_link.returncode, 0)
            self.assertTrue(sentinel.is_symlink())
            self.assertEqual(outside.read_text(encoding="utf-8"), "must remain unchanged\n")

            sentinel.unlink()
            created = create()
            self.assertEqual(created.returncode, 0, created.stderr)
            expected = (
                'require("node:fs").writeFileSync("/workspace/.native-mcp-node-options-ran", "ran");\n'
            )
            self.assertEqual(sentinel.read_text(encoding="utf-8"), expected)
            duplicate = create()
            self.assertNotEqual(duplicate.returncode, 0)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), expected)

    def test_owner_runbook_invalid_guest_path_check_rejects_existing_paths(self):
        runbook = (ROOT / "docs/workflows/native-mcp-prerequisite.md").read_text(
            encoding="utf-8")
        helper_marker = "assert_guest_path_absent() {"
        self.assertIn(helper_marker, runbook)
        start = runbook.index(helper_marker)
        end = runbook.index("\n}\n", start) + 2
        function = runbook[start:end]
        code_marker = "./lab vm --profile \"$PROFILE\" exec -- /usr/bin/python3 -c '\n"
        self.assertIn(code_marker, function)
        source = function.split(code_marker, 1)[1].split(
            "\n' \"$1\" || {", 1)[0]

        with tempfile.TemporaryDirectory(prefix="native-mcp-invalid-path-check-") as temporary:
            root = pathlib.Path(temporary)
            absent = root / "missing-store"
            existing = root / "created-store"

            def check(path):
                return subprocess.run(
                    [sys.executable, "-c", source, str(path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )

            self.assertEqual(check(absent).returncode, 0)
            existing.mkdir()
            self.assertNotEqual(check(existing).returncode, 0)
            existing.rmdir()
            existing.symlink_to(absent)
            self.assertNotEqual(check(existing).returncode, 0)

    def test_owner_runbook_protected_store_check_requires_an_exact_setting(self):
        runbook = (ROOT / "docs/workflows/native-mcp-prerequisite.md").read_text(
            encoding="utf-8")
        helper_marker = "assert_protected_ticket_store_is() {"
        self.assertIn(helper_marker, runbook)
        start = runbook.index(helper_marker)
        end = runbook.index("\n}\n", start) + 2
        function = runbook[start:end]
        with tempfile.TemporaryDirectory(prefix="native-mcp-protected-setting-") as temporary:
            root = pathlib.Path(temporary)
            fake_lab = root / "lab"
            fake_lab.write_text(
                '#!/bin/sh\nprintf "%s\\n" "${FAKE_TICKET_STORE-}"\n',
                encoding="utf-8",
            )
            fake_lab.chmod(0o700)
            script = function + '\nPROFILE=fixture; assert_protected_ticket_store_is "$1"'

            def check(expected, actual):
                env = dict(os.environ, FAKE_TICKET_STORE=actual)
                return subprocess.run(
                    ["bash", "-c", script, "bash", expected],
                    cwd=root,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )

            self.assertEqual(check("/guest/assigned", "/guest/assigned").returncode, 0)
            self.assertNotEqual(check("/guest/assigned", "/guest/other").returncode, 0)

    def test_owner_runbook_invalid_store_tui_failure_blocks_restore(self):
        runbook = (ROOT / "docs/workflows/native-mcp-prerequisite.md").read_text(
            encoding="utf-8")
        helper_marker = "confirm_invalid_store_tui() {"
        self.assertIn(helper_marker, runbook)
        start = runbook.index(helper_marker)
        end = runbook.index("\n}\n", start) + 2
        function = runbook[start:end]

        with tempfile.TemporaryDirectory(prefix="native-mcp-invalid-tui-gate-") as temporary:
            root = pathlib.Path(temporary)
            fake_lab = root / "lab"
            fake_lab.write_text(
                '#!/bin/sh\n'
                'test "$4" = tui || exit 90\n'
                'exit "${FAKE_TUI_STATUS-0}"\n',
                encoding="utf-8",
            )
            fake_lab.chmod(0o700)
            script = (
                function + '\nPROFILE=fixture; '
                'confirm_invalid_store_tui "fixture" || exit 1; echo RESTORE'
            )

            failed_tui_with_confirmation = subprocess.run(
                ["bash", "-c", script, "bash"],
                cwd=root,
                env=dict(os.environ, FAKE_TUI_STATUS="23"),
                input="FAIL_CLOSED_CONFIRMED\n",
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(failed_tui_with_confirmation.returncode, 0)
            self.assertNotIn("RESTORE", failed_tui_with_confirmation.stdout)

            successful_tui_without_confirmation = subprocess.run(
                ["bash", "-c", script, "bash"],
                cwd=root,
                env=dict(os.environ, FAKE_TUI_STATUS="0"),
                input="",
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(successful_tui_without_confirmation.returncode, 0)
            self.assertNotIn("RESTORE", successful_tui_without_confirmation.stdout)

            confirmed_tui = subprocess.run(
                ["bash", "-c", script, "bash"],
                cwd=root,
                env=dict(os.environ, FAKE_TUI_STATUS="0"),
                input="FAIL_CLOSED_CONFIRMED\n",
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(confirmed_tui.returncode, 0, confirmed_tui.stderr)
            self.assertIn("RESTORE", confirmed_tui.stdout)

            rejected_confirmation = subprocess.run(
                ["bash", "-c", script, "bash"],
                cwd=root,
                env=dict(os.environ, FAKE_TUI_STATUS="0"),
                input="NOT_CONFIRMED\n",
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(rejected_confirmation.returncode, 0)
            self.assertNotIn("RESTORE", rejected_confirmation.stdout)

    def test_owner_runbook_tui_state_probe_verifies_assigned_store_without_printing(self):
        runbook = (ROOT / "docs/workflows/native-mcp-prerequisite.md").read_text(
            encoding="utf-8")
        snapshot_function = runbook.split("snapshot_assigned_ticket_store() {", 1)[1]
        code_marker = "./lab vm --profile \"$PROFILE\" exec -- /usr/bin/python3 - \"$TICKET_STORE\" \"$@\" <<'PY'\n"
        self.assertIn(code_marker, snapshot_function)
        source = snapshot_function.split(code_marker, 1)[1].split("\nPY", 1)[0]

        with tempfile.TemporaryDirectory(prefix="native-mcp-tui-store-check-") as temporary:
            store = pathlib.Path(temporary)
            ticket_path = store / "ticket-001.json"
            title = "native-mcp-tui-state-fixture"

            def check(timeout=5):
                return subprocess.run(
                    [sys.executable, "-c", source, str(store), title, "active"],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=timeout,
                )

            ticket_path.write_text(
                json.dumps({"title": title, "status": "active",
                            "private_note": "must never be printed"}),
                encoding="utf-8",
            )
            passed = check()
            self.assertEqual(passed.returncode, 0, passed.stderr)
            self.assertNotIn("private_note", passed.stdout + passed.stderr)
            ticket_path.write_text(json.dumps({"title": title, "status": "draft"}),
                                   encoding="utf-8")
            rejected = check()
            self.assertNotEqual(rejected.returncode, 0)
            self.assertNotIn("private_note", rejected.stdout + rejected.stderr)
            ticket_path.write_text(json.dumps({"title": title, "status": "active"}),
                                   encoding="utf-8")

            duplicate = store / "ticket-002.json"
            duplicate.write_text(json.dumps({"title": title, "status": "active"}),
                                 encoding="utf-8")
            duplicate_rejected = check()
            self.assertNotEqual(duplicate_rejected.returncode, 0)
            duplicate.unlink()

            outside = pathlib.Path(temporary) / "outside-ticket.json"
            outside.write_text(
                json.dumps({"title": title, "status": "active",
                            "private_note": "must never be followed"}),
                encoding="utf-8",
            )
            symlink = store / "ticket-002.json"
            symlink.symlink_to(outside)
            symlink_rejected = check()
            self.assertNotEqual(symlink_rejected.returncode, 0)
            self.assertNotIn("must never be followed",
                             symlink_rejected.stdout + symlink_rejected.stderr)
            symlink.unlink()

            os.mkfifo(store / "ticket-002.json")
            fifo_rejected = check(timeout=5)
            self.assertNotEqual(fifo_rejected.returncode, 0)
            self.assertNotIn("private_note", fifo_rejected.stdout + fifo_rejected.stderr)

    def test_owner_runbook_store_preflight_requires_a_zero_result_search(self):
        runbook = (ROOT / "docs/workflows/native-mcp-prerequisite.md").read_text(
            encoding="utf-8")
        marker = 'python3 - "$MCP_INDEX_INIT_OUTPUT" <<\'PY\' || exit 1\n'
        self.assertIn(marker, runbook)
        parser = runbook.split(marker, 1)[1].split("\nPY", 1)[0]

        def check(count: int):
            output = json.dumps({
                "result": {"structuredContent": {"tickets": [], "count": count}},
                "jsonrpc": "2.0",
                "id": 5,
            })
            return subprocess.run(
                [sys.executable, "-c", parser, output],
                capture_output=True,
                text=True,
                check=False,
            )

        self.assertEqual(check(0).returncode, 0)
        self.assertNotEqual(check(1).returncode, 0)


if __name__ == "__main__":
    unittest.main()
